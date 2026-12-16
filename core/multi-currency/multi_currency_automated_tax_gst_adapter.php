<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

use Generator;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use Throwable;

/**
 * Multi-Currency & Automated Tax/GST Sidecar & gRPC/mTLS Adapter (R20-F02).
 *
 * Operates 100% standalone in L1 mode by default, supports mTLS HTTPS/gRPC-Web
 * and bidirectional streaming dispatch to einvoice-svc with [SES-2] resilience,
 * and falls back deterministically in degraded mode.
 */
final class MultiCurrencyAutomatedTaxGstAdapter
{
    public const MODE_STANDALONE_L1 = 'standalone_l1';
    public const MODE_MTLS_SIDECAR = 'mtls_sidecar';
    public const MODE_DEGRADED = 'degraded';

    public const DEFAULT_CONNECT_TIMEOUT_MS = 1500;
    public const DEFAULT_SYNC_TIMEOUT_MS = 5000;
    public const DEFAULT_MEDIA_PDF_TIMEOUT_MS = 30000;
    public const DEFAULT_MAX_RETRIES = 3;

    public const DEFAULT_CB_FAILURE_THRESHOLD = 5;
    public const DEFAULT_CB_OPEN_TIMEOUT_SECONDS = 30.0;
    public const DEFAULT_CB_HEALTH_PROBE_INTERVAL_SECONDS = 15.0;

    public const PROVIDER_UNAVAILABLE_CODE = 'OWN20_PROVIDER_UNAVAILABLE';
    public const MAX_CORRELATION_ID_LENGTH = 64;

    private string $mode;
    private string $endpoint;
    private bool $requireMtls;
    private string $certPath;
    private string $keyPath;
    private string $caPath;
    private int $connectTimeoutMs;
    private int $syncTimeoutMs;
    private int $mediaPdfTimeoutMs;
    private int $maxRetries;

    /** @var list<string> */
    private array $allowedHosts;

    private CircuitBreaker $circuitBreaker;

    /** @var callable|null */
    private $transport;

    /** @var callable */
    private $sleeper;

    private ?ClientInterface $httpClient;

    /**
     * @param array<string, mixed> $config
     * @param CircuitBreaker|null $circuitBreaker
     * @param callable|null $transport fn(string $method, string $url, array<string, mixed> $options): array{status: int, body?: mixed, headers?: array<string, mixed>}
     * @param callable|null $sleeper fn(int $microseconds): void
     */
    public function __construct(
        array $config = [],
        ?CircuitBreaker $circuitBreaker = null,
        ?callable $transport = null,
        ?callable $sleeper = null
    ) {
        $mode = is_string($config['mode'] ?? null) ? trim($config['mode']) : self::MODE_STANDALONE_L1;
        if (!in_array($mode, [self::MODE_STANDALONE_L1, self::MODE_MTLS_SIDECAR, self::MODE_DEGRADED], true)) {
            throw new DomainException(
                sprintf('Unsupported sidecar mode "%s".', $mode),
                'INVALID_SIDECAR_MODE',
                422,
                ['mode' => $mode]
            );
        }

        $this->mode = $mode;
        $this->endpoint = is_string($config['endpoint'] ?? null) ? trim($config['endpoint']) : '';
        $this->requireMtls = (bool) ($config['require_mtls'] ?? false);
        $this->certPath = is_string($config['cert_path'] ?? null)
            ? $config['cert_path']
            : (is_string($config['mtls_cert_path'] ?? null) ? $config['mtls_cert_path'] : '');
        $this->keyPath = is_string($config['key_path'] ?? null)
            ? $config['key_path']
            : (is_string($config['mtls_key_path'] ?? null) ? $config['mtls_key_path'] : '');
        $this->caPath = is_string($config['ca_path'] ?? null)
            ? $config['ca_path']
            : (is_string($config['mtls_ca_path'] ?? null) ? $config['mtls_ca_path'] : '');

        $this->connectTimeoutMs = max(1, (int) ($config['connect_timeout_ms'] ?? self::DEFAULT_CONNECT_TIMEOUT_MS));
        $this->syncTimeoutMs = max(1, (int) ($config['sync_timeout_ms'] ?? self::DEFAULT_SYNC_TIMEOUT_MS));
        $this->mediaPdfTimeoutMs = max(1, (int) ($config['media_pdf_timeout_ms'] ?? self::DEFAULT_MEDIA_PDF_TIMEOUT_MS));
        $this->maxRetries = max(0, (int) ($config['max_retries'] ?? self::DEFAULT_MAX_RETRIES));

        $rawAllowedHosts = $config['allowed_hosts'] ?? [];
        $allowedHosts = [];
        if (is_array($rawAllowedHosts)) {
            foreach ($rawAllowedHosts as $host) {
                if (is_string($host) && trim($host) !== '') {
                    $allowedHosts[] = strtolower(trim($host, " \t\n\r\0\x0B."));
                }
            }
        }
        $this->allowedHosts = array_values(array_unique($allowedHosts));

        $cbFailureThreshold = max(1, (int) ($config['circuit_breaker_failure_threshold'] ?? self::DEFAULT_CB_FAILURE_THRESHOLD));
        $cbOpenTimeout = max(0.1, (float) ($config['circuit_breaker_open_timeout_seconds'] ?? self::DEFAULT_CB_OPEN_TIMEOUT_SECONDS));
        $cbProbeInterval = max(0.1, (float) ($config['circuit_breaker_health_probe_interval_seconds'] ?? self::DEFAULT_CB_HEALTH_PROBE_INTERVAL_SECONDS));

        $this->circuitBreaker = $circuitBreaker ?? new CircuitBreaker(
            $cbFailureThreshold,
            $cbOpenTimeout,
            $cbProbeInterval
        );

        $this->transport = $transport;
        $this->sleeper = $sleeper ?? static function (int $microseconds): void {
            if ($microseconds > 0) {
                usleep($microseconds);
            }
        };
        $this->httpClient = ($config['http_client'] ?? null) instanceof ClientInterface
            ? $config['http_client']
            : null;
    }

    /**
     * Return the active adapter mode.
     */
    public function getMode(): string
    {
        return $this->mode;
    }

    /**
     * Return the underlying CircuitBreaker instance.
     */
    public function getCircuitBreaker(): CircuitBreaker
    {
        return $this->circuitBreaker;
    }

    /**
     * Build the canonical [SES-2] provider-unavailable error envelope.
     *
     * @return array{
     *     code: string,
     *     retryable: bool,
     *     degraded_fallback_used: bool,
     *     correlation_id: string
     * }
     */
    public function buildErrorEnvelope(
        string $correlationId,
        bool $retryable = true,
        bool $degradedFallbackUsed = true
    ): array {
        $this->validateCorrelationId($correlationId);

        return [
            'code' => self::PROVIDER_UNAVAILABLE_CODE,
            'retryable' => $retryable,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * Validate sidecar endpoint URL against SSRF, scheme, credential, and allowlist rules.
     *
     * @throws DomainException
     */
    public function validateEndpoint(string $url): void
    {
        if ($url === '' || preg_match('/[\x00-\x1F\x7F]/', $url) === 1) {
            throw new DomainException(
                'Sidecar endpoint URL must be non-empty and free of control characters.',
                'INVALID_SIDECAR_ENDPOINT',
                422
            );
        }

        $parts = parse_url($url);
        if (!is_array($parts)) {
            throw new DomainException(
                'Sidecar endpoint URL could not be parsed.',
                'INVALID_SIDECAR_ENDPOINT',
                422
            );
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new DomainException(
                'Sidecar endpoint must use HTTPS.',
                'INVALID_SIDECAR_ENDPOINT',
                422,
                ['scheme' => $scheme]
            );
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new DomainException(
                'Sidecar endpoint URL must not embed credentials.',
                'INVALID_SIDECAR_ENDPOINT',
                422
            );
        }

        $rawHost = (string) ($parts['host'] ?? '');
        if ($rawHost === '') {
            throw new DomainException(
                'Sidecar endpoint URL must include a valid host.',
                'INVALID_SIDECAR_ENDPOINT',
                422
            );
        }

        $unbracketed = trim($rawHost, '[]');
        $normalizedHost = strtolower(rtrim($unbracketed, '.'));
        if ($normalizedHost === '') {
            throw new DomainException(
                'Sidecar endpoint URL host is empty after normalization.',
                'INVALID_SIDECAR_ENDPOINT',
                422
            );
        }

        if ($this->isForbiddenHostname($normalizedHost)) {
            throw new DomainException(
                'Sidecar endpoint hostname targets a forbidden local or internal address.',
                'SSRF_BLOCKED_HOST',
                422,
                ['host' => $normalizedHost]
            );
        }

        if ($this->isObfuscatedIpv4Hostname($normalizedHost)) {
            throw new DomainException(
                'Sidecar endpoint hostname uses an obfuscated IPv4 representation.',
                'SSRF_BLOCKED_IP',
                422,
                ['host' => $normalizedHost]
            );
        }

        if (str_contains($normalizedHost, '%')) {
            throw new DomainException(
                'Sidecar endpoint hostname must not contain zone identifiers or percent-encoding.',
                'SSRF_BLOCKED_HOST',
                422,
                ['host' => $normalizedHost]
            );
        }

        if (filter_var($normalizedHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if ($this->isForbiddenIpv4($normalizedHost)) {
                throw new DomainException(
                    'Sidecar endpoint IPv4 address falls within a blocked range.',
                    'SSRF_BLOCKED_IP',
                    422,
                    ['ip' => $normalizedHost]
                );
            }
        } elseif (filter_var($normalizedHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            if ($this->isForbiddenIpv6($normalizedHost)) {
                throw new DomainException(
                    'Sidecar endpoint IPv6 address falls within a blocked range.',
                    'SSRF_BLOCKED_IP',
                    422,
                    ['ip' => $normalizedHost]
                );
            }
        } elseif (!str_contains($normalizedHost, '.')) {
            throw new DomainException(
                'Sidecar endpoint hostname must be a fully qualified domain name.',
                'SSRF_BLOCKED_HOST',
                422,
                ['host' => $normalizedHost]
            );
        }

        // Validate DNS-resolved A/AAAA records when host is an FQDN (defense against DNS rebinding SSRF)
        if (
            filter_var($normalizedHost, FILTER_VALIDATE_IP) === false
            && function_exists('dns_get_record')
            && !$this->isHostAllowed($normalizedHost)
        ) {
            $records = @dns_get_record($normalizedHost, DNS_A | DNS_AAAA);
            if (is_array($records)) {
                foreach ($records as $record) {
                    $resolvedIp = $record['ip'] ?? $record['ipv6'] ?? null;
                    if (!is_string($resolvedIp)) {
                        continue;
                    }
                    if (
                        (filter_var($resolvedIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false && $this->isForbiddenIpv4($resolvedIp))
                        || (filter_var($resolvedIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false && $this->isForbiddenIpv6($resolvedIp))
                    ) {
                        throw new DomainException(
                            'Sidecar endpoint resolved to a forbidden private or metadata IP address.',
                            'SSRF_BLOCKED_IP',
                            422,
                            ['host' => $normalizedHost]
                        );
                    }
                }
            }
        }

        if ($this->allowedHosts !== [] && !$this->isHostAllowed($normalizedHost)) {
            throw new DomainException(
                'Sidecar endpoint host is not in the configured allowlist.',
                'SIDECAR_HOST_NOT_ALLOWED',
                422,
                ['host' => $normalizedHost]
            );
        }
    }

    /**
     * Validate mTLS certificate, key, and CA paths.
     *
     * Always rejects null bytes, traversal segments, or unreadable files for any
     * non-empty path even when require_mtls is false.
     *
     * @throws DomainException
     */
    public function validateMtlsConfig(): void
    {
        $paths = [
            'cert_path' => $this->certPath,
            'key_path' => $this->keyPath,
            'ca_path' => $this->caPath,
        ];

        foreach ($paths as $field => $path) {
            if ($path === '') {
                if ($this->requireMtls) {
                    throw new DomainException(
                        sprintf('mTLS configuration requires a non-empty %s.', $field),
                        'INVALID_MTLS_CONFIG',
                        422,
                        ['field' => $field]
                    );
                }

                continue;
            }

            if (str_contains($path, "\0") || preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
                throw new DomainException(
                    sprintf('mTLS %s contains null bytes or control characters.', $field),
                    'INVALID_MTLS_PATH',
                    422,
                    ['field' => $field]
                );
            }

            if (str_contains($path, '..')) {
                throw new DomainException(
                    sprintf('mTLS %s must not contain path traversal segments.', $field),
                    'INVALID_MTLS_PATH',
                    422,
                    ['field' => $field]
                );
            }

            if (!is_file($path) || !is_readable($path)) {
                throw new DomainException(
                    sprintf('mTLS %s does not reference a readable file.', $field),
                    'UNREADABLE_MTLS_FILE',
                    422,
                    ['field' => $field]
                );
            }
        }
    }

    /**
     * Build hardened HTTP transport options for sidecar requests.
     *
     * @param array<string, string> $extraHeaders
     * @param array<string, mixed>|null $jsonBody
     * @return array<string, mixed>
     */
    public function buildTransportOptions(
        bool $isMediaPdf = false,
        string $correlationId = '',
        array $extraHeaders = [],
        ?array $jsonBody = null
    ): array {
        if ($correlationId !== '') {
            $this->validateCorrelationId($correlationId);
        }

        $headers = array_merge([
            'Accept' => 'application/json',
            'X-Schema-Version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'X-Feature-Owner' => MultiCurrencyAutomatedTaxGstSchema::CANONICAL_OWNER,
        ], $extraHeaders);

        if ($correlationId !== '') {
            $headers['X-Correlation-Id'] = $correlationId;
        }

        $options = [
            'allow_redirects' => false,
            'http_errors' => false,
            'connect_timeout' => round($this->connectTimeoutMs / 1000.0, 3),
            'timeout' => round(($isMediaPdf ? $this->mediaPdfTimeoutMs : $this->syncTimeoutMs) / 1000.0, 3),
            'verify' => $this->caPath !== '' ? $this->caPath : true,
            'headers' => $headers,
        ];

        if ($this->certPath !== '') {
            $options['cert'] = $this->certPath;
        }

        if ($this->keyPath !== '') {
            $options['ssl_key'] = $this->keyPath;
        }

        if ($jsonBody !== null) {
            $options['json'] = $jsonBody;
        }

        return $options;
    }

    /**
     * Dispatch a multi-currency tax/GST execution payload to the configured backend.
     *
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public function dispatch(array $context, string $correlationId, bool $isMediaPdf = false): array
    {
        $this->validateCorrelationId($correlationId);

        if ($this->mode === self::MODE_STANDALONE_L1) {
            return [
                'mode' => self::MODE_STANDALONE_L1,
                'status' => 'STANDALONE_L1',
                'dispatched' => false,
                'degraded_fallback_used' => false,
                'correlation_id' => $correlationId,
                'error_envelope' => null,
                'sidecar_response' => null,
                'circuit_state' => $this->circuitBreaker->getState(),
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'mode' => self::MODE_DEGRADED,
                'status' => 'DEGRADED_FALLBACK',
                'dispatched' => false,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'sidecar_response' => null,
                'circuit_state' => $this->circuitBreaker->getState(),
            ];
        }

        $this->validateEndpoint($this->endpoint);
        $this->validateMtlsConfig();

        if (!$this->circuitBreaker->canAttempt()) {
            if ($this->circuitBreaker->shouldRunHealthProbe()) {
                $probe = $this->probeHealth($correlationId);
                if (!($probe['healthy'] ?? false)) {
                    return [
                        'mode' => self::MODE_MTLS_SIDECAR,
                        'status' => 'DEGRADED_FALLBACK',
                        'dispatched' => false,
                        'degraded_fallback_used' => true,
                        'correlation_id' => $correlationId,
                        'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                        'sidecar_response' => null,
                        'circuit_state' => $this->circuitBreaker->getState(),
                    ];
                }
            } else {
                return [
                    'mode' => self::MODE_MTLS_SIDECAR,
                    'status' => 'DEGRADED_FALLBACK',
                    'dispatched' => false,
                    'degraded_fallback_used' => true,
                    'correlation_id' => $correlationId,
                    'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                    'sidecar_response' => null,
                    'circuit_state' => $this->circuitBreaker->getState(),
                ];
            }
        }

        $url = rtrim($this->endpoint, '/') . '/v1/multi-currency-tax/dispatch';
        $options = $this->buildTransportOptions(
            $isMediaPdf,
            $correlationId,
            ['Content-Type' => 'application/json'],
            $context
        );

        $attempt = 0;
        $maxAttempts = 1 + $this->maxRetries;

        while ($attempt < $maxAttempts) {
            $attempt++;

            try {
                $response = $this->sendRequest('POST', $url, $options);
                $statusCode = (int) $response['status'];
                $decodedBody = $this->normalizeBody($response['body'] ?? null);

                if ($statusCode >= 200 && $statusCode < 300) {
                    $this->circuitBreaker->recordSuccess();

                    return [
                        'mode' => self::MODE_MTLS_SIDECAR,
                        'status' => 'DISPATCHED',
                        'dispatched' => true,
                        'degraded_fallback_used' => false,
                        'correlation_id' => $correlationId,
                        'http_status' => $statusCode,
                        'attempts' => $attempt,
                        'error_envelope' => null,
                        'sidecar_response' => $decodedBody,
                        'circuit_state' => $this->circuitBreaker->getState(),
                    ];
                }

                $isRetryable = $statusCode === 429 || $statusCode >= 500 || $statusCode === 0;
                if (!$isRetryable) {
                    return [
                        'mode' => self::MODE_MTLS_SIDECAR,
                        'status' => 'DEGRADED_FALLBACK',
                        'dispatched' => false,
                        'degraded_fallback_used' => true,
                        'correlation_id' => $correlationId,
                        'http_status' => $statusCode,
                        'attempts' => $attempt,
                        'error_envelope' => $this->buildErrorEnvelope($correlationId, false, true),
                        'sidecar_response' => $decodedBody,
                        'circuit_state' => $this->circuitBreaker->getState(),
                    ];
                }
            } catch (Throwable) {
                $isRetryable = true;
            }

            if ($attempt < $maxAttempts) {
                ($this->sleeper)($this->computeBackoffMicroseconds($attempt));
            }
        }

        $this->circuitBreaker->recordFailure();

        return [
            'mode' => self::MODE_MTLS_SIDECAR,
            'status' => 'DEGRADED_FALLBACK',
            'dispatched' => false,
            'degraded_fallback_used' => true,
            'correlation_id' => $correlationId,
            'attempts' => $attempt,
            'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
            'sidecar_response' => null,
            'circuit_state' => $this->circuitBreaker->getState(),
        ];
    }

    /**
     * gRPC bidirectional streaming contract adapter for windowed batch processing.
     *
     * Yields per-chunk ack/result frames or falls back deterministically when degraded.
     *
     * @param iterable<int, array<string, mixed>> $windowBatches
     * @return Generator<int, array<string, mixed>>
     */
    public function dispatchBidiStream(iterable $windowBatches, string $correlationId): Generator
    {
        $this->validateCorrelationId($correlationId);

        if ($this->mode === self::MODE_MTLS_SIDECAR) {
            $this->validateEndpoint($this->endpoint);
            $this->validateMtlsConfig();
        }

        $sequence = 0;
        $degradedStream = $this->mode === self::MODE_DEGRADED;

        foreach ($windowBatches as $batch) {
            $sequence++;
            $encoded = json_encode($batch, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $checksum = hash('sha256', is_string($encoded) ? $encoded : '{}');
            $itemCount = is_array($batch['items'] ?? null) ? count($batch['items']) : count($batch);

            if ($this->mode === self::MODE_STANDALONE_L1) {
                yield [
                    'sequence' => $sequence,
                    'ack' => true,
                    'mode' => self::MODE_STANDALONE_L1,
                    'status' => 'STANDALONE_L1_ACK',
                    'item_count' => $itemCount,
                    'checksum' => $checksum,
                    'degraded_fallback_used' => false,
                    'correlation_id' => $correlationId,
                    'error_envelope' => null,
                    'result' => $batch,
                ];

                continue;
            }

            if ($degradedStream || !$this->circuitBreaker->canAttempt()) {
                $degradedStream = true;
                yield [
                    'sequence' => $sequence,
                    'ack' => true,
                    'mode' => $this->mode,
                    'status' => 'DEGRADED_FALLBACK_ACK',
                    'item_count' => $itemCount,
                    'checksum' => $checksum,
                    'degraded_fallback_used' => true,
                    'correlation_id' => $correlationId,
                    'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                    'result' => $batch,
                ];

                continue;
            }

            $url = rtrim($this->endpoint, '/') . '/v1/multi-currency-tax/stream-chunk';
            $options = $this->buildTransportOptions(
                false,
                $correlationId,
                [
                    'Content-Type' => 'application/json',
                    'X-Grpc-Contract' => 'einvoice-svc.v1.MultiCurrencyTax/BidiBatchStream',
                    'X-Stream-Sequence' => (string) $sequence,
                ],
                [
                    'sequence' => $sequence,
                    'checksum' => $checksum,
                    'batch' => $batch,
                ]
            );

            try {
                $response = $this->sendRequest('POST', $url, $options);
                $statusCode = (int) $response['status'];
                if ($statusCode >= 200 && $statusCode < 300) {
                    $this->circuitBreaker->recordSuccess();
                    yield [
                        'sequence' => $sequence,
                        'ack' => true,
                        'mode' => self::MODE_MTLS_SIDECAR,
                        'status' => 'SIDECAR_STREAM_ACK',
                        'item_count' => $itemCount,
                        'checksum' => $checksum,
                        'degraded_fallback_used' => false,
                        'correlation_id' => $correlationId,
                        'error_envelope' => null,
                        'result' => $this->normalizeBody($response['body'] ?? null),
                    ];

                    continue;
                }
            } catch (Throwable) {
                // Fall through to deterministic degraded fallback for this and remaining chunks.
            }

            $this->circuitBreaker->recordFailure();
            $degradedStream = true;

            yield [
                'sequence' => $sequence,
                'ack' => true,
                'mode' => self::MODE_MTLS_SIDECAR,
                'status' => 'DEGRADED_FALLBACK_ACK',
                'item_count' => $itemCount,
                'checksum' => $checksum,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'result' => $batch,
            ];
        }
    }

    /**
     * Probe sidecar /healthz endpoint and update circuit breaker state.
     *
     * @return array<string, mixed>
     */
    public function probeHealth(string $correlationId): array
    {
        $this->validateCorrelationId($correlationId);

        if ($this->mode === self::MODE_STANDALONE_L1) {
            return [
                'healthy' => true,
                'mode' => self::MODE_STANDALONE_L1,
                'circuit_state' => $this->circuitBreaker->getState(),
                'correlation_id' => $correlationId,
                'error_envelope' => null,
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'healthy' => false,
                'mode' => self::MODE_DEGRADED,
                'circuit_state' => $this->circuitBreaker->getState(),
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
            ];
        }

        $this->validateEndpoint($this->endpoint);
        $this->validateMtlsConfig();
        $this->circuitBreaker->markHealthProbeAttempted();

        $url = rtrim($this->endpoint, '/') . '/healthz';
        $options = $this->buildTransportOptions(false, $correlationId);

        try {
            $response = $this->sendRequest('GET', $url, $options);
            $statusCode = (int) $response['status'];

            if ($statusCode >= 200 && $statusCode < 300) {
                $this->circuitBreaker->recordSuccess();

                return [
                    'healthy' => true,
                    'mode' => self::MODE_MTLS_SIDECAR,
                    'http_status' => $statusCode,
                    'circuit_state' => $this->circuitBreaker->getState(),
                    'correlation_id' => $correlationId,
                    'error_envelope' => null,
                ];
            }
        } catch (Throwable) {
            // Recorded as probe failure below.
        }

        $this->circuitBreaker->recordFailure();

        return [
            'healthy' => false,
            'mode' => self::MODE_MTLS_SIDECAR,
            'circuit_state' => $this->circuitBreaker->getState(),
            'correlation_id' => $correlationId,
            'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
        ];
    }

    /**
     * @throws DomainException
     */
    private function validateCorrelationId(string $correlationId): void
    {
        if (
            $correlationId === ''
            || strlen($correlationId) > self::MAX_CORRELATION_ID_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $correlationId) === 1
        ) {
            throw new DomainException(
                'Correlation ID must be 1 to 64 printable ASCII/UTF-8 characters without control characters.',
                'INVALID_CORRELATION_ID',
                400
            );
        }
    }

    /**
     * @param array<string, mixed> $options
     * @return array{status: int, body?: mixed, headers?: array<string, mixed>}
     */
    private function sendRequest(string $method, string $url, array $options): array
    {
        if ($this->transport !== null) {
            /** @var array{status: int, body?: mixed, headers?: array<string, mixed>} $result */
            $result = ($this->transport)($method, $url, $options);

            return $result;
        }

        if ($this->httpClient === null) {
            $this->httpClient = new Client();
        }

        $psrResponse = $this->httpClient->request($method, $url, $options);
        $rawBody = (string) $psrResponse->getBody();

        return [
            'status' => $psrResponse->getStatusCode(),
            'body' => $rawBody,
            'headers' => $psrResponse->getHeaders(),
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function normalizeBody(mixed $body): ?array
    {
        if (is_array($body)) {
            return $body;
        }

        if (is_string($body) && trim($body) !== '') {
            $decoded = json_decode($body, true);
            if (is_array($decoded)) {
                return $decoded;
            }

            return ['raw' => $body];
        }

        return null;
    }

    /**
     * Compute bounded exponential backoff with jitter in microseconds.
     */
    private function computeBackoffMicroseconds(int $attempt): int
    {
        $baseMs = min(400, (int) (50 * (2 ** max(0, $attempt - 1))));
        $jitterMs = random_int(0, max(1, (int) floor($baseMs * 0.25)));

        return ($baseMs + $jitterMs) * 1000;
    }

    private function isForbiddenHostname(string $host): bool
    {
        if (in_array($host, [
            'localhost',
            'ip6-localhost',
            'ip6-loopback',
            'metadata.google.internal',
            'metadata.goog',
            'instance-data',
        ], true)) {
            return true;
        }

        foreach (['.localhost', '.local', '.internal', '.localdomain', '.home.arpa', '.cluster.local'] as $suffix) {
            if (str_ends_with($host, $suffix)) {
                return true;
            }
        }

        return false;
    }

    private function isObfuscatedIpv4Hostname(string $host): bool
    {
        if (preg_match('/^\d+$/', $host) === 1 || preg_match('/^0x[0-9a-f]+$/i', $host) === 1) {
            return true;
        }

        $labels = explode('.', $host);
        if (count($labels) < 2) {
            return false;
        }

        $allNumericStyle = true;
        foreach ($labels as $label) {
            if (preg_match('/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i', $label) !== 1) {
                $allNumericStyle = false;
                break;
            }
        }

        if (!$allNumericStyle) {
            return false;
        }

        if (count($labels) !== 4) {
            return true;
        }

        foreach ($labels as $label) {
            if (preg_match('/^0x/i', $label) === 1) {
                return true;
            }
            if (strlen($label) > 1 && str_starts_with($label, '0')) {
                return true;
            }
        }

        return false;
    }

    private function isForbiddenIpv4(string $ip): bool
    {
        $long = ip2long($ip);
        if ($long === false) {
            return true;
        }

        $unsigned = (int) sprintf('%u', $long);

        $blockedCidrs = [
            ['0.0.0.0', 8],
            ['10.0.0.0', 8],
            ['100.64.0.0', 10],
            ['127.0.0.0', 8],
            ['169.254.0.0', 16],
            ['172.16.0.0', 12],
            ['192.0.0.0', 24],
            ['192.0.2.0', 24],
            ['192.168.0.0', 16],
            ['198.18.0.0', 15],
            ['198.51.100.0', 24],
            ['203.0.113.0', 24],
            ['224.0.0.0', 4],
            ['240.0.0.0', 4],
        ];

        foreach ($blockedCidrs as [$network, $prefix]) {
            $netLong = ip2long($network);
            if ($netLong === false) {
                continue;
            }

            $netUnsigned = (int) sprintf('%u', $netLong);
            $mask = (~0 << (32 - $prefix)) & 0xFFFFFFFF;
            if (($unsigned & $mask) === ($netUnsigned & $mask)) {
                return true;
            }
        }

        return false;
    }

    private function isForbiddenIpv6(string $ip): bool
    {
        $packed = inet_pton($ip);
        if (!is_string($packed) || strlen($packed) !== 16) {
            return true;
        }

        // Unspecified (::) and loopback (::1)
        if ($packed === str_repeat("\x00", 16) || $packed === str_repeat("\x00", 15) . "\x01") {
            return true;
        }

        $firstByte = ord($packed[0]);
        $secondByte = ord($packed[1]);

        // ULA fc00::/7
        if (($firstByte & 0xFE) === 0xFC) {
            return true;
        }

        // Link-local fe80::/10
        if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) {
            return true;
        }

        // Multicast ff00::/8
        if ($firstByte === 0xFF) {
            return true;
        }

        // IPv4-mapped ::ffff:0:0/96
        if (substr($packed, 0, 10) === str_repeat("\x00", 10) && substr($packed, 10, 2) === "\xFF\xFF") {
            return true;
        }

        // IPv4-compatible ::/96
        if (substr($packed, 0, 12) === str_repeat("\x00", 12)) {
            return true;
        }

        // NAT64 well-known prefix 64:ff9b::/96
        if (substr($packed, 0, 12) === "\x00\x64\xFF\x9B" . str_repeat("\x00", 8)) {
            return true;
        }

        // 6to4 2002::/16
        if ($firstByte === 0x20 && $secondByte === 0x02) {
            return true;
        }

        return false;
    }

    private function isHostAllowed(string $host): bool
    {
        foreach ($this->allowedHosts as $allowed) {
            if ($allowed === $host) {
                return true;
            }

            if (str_starts_with($allowed, '*.') && str_ends_with($host, substr($allowed, 1))) {
                return true;
            }
        }

        return false;
    }
}
