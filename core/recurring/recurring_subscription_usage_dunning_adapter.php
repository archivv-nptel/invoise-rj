<?php

declare(strict_types=1);

namespace Core\Recurring;

use JsonException;

class RecurringSubscriptionUsageDunningAdapter
{
    public const MODE_STANDALONE_L1 = 'standalone_l1';
    public const MODE_MTLS_SIDECAR = 'mtls_sidecar';
    public const MODE_DEGRADED = 'degraded';

    public const DEFAULT_CONNECT_TIMEOUT_MS = 1500;
    public const DEFAULT_SYNC_TIMEOUT_MS = 5000;
    public const DEFAULT_MEDIA_PDF_TIMEOUT_MS = 30000;
    public const DEFAULT_MAX_RETRIES = 3;

    public const DEFAULT_CB_FAILURE_THRESHOLD = 5;
    public const DEFAULT_CB_OPEN_SECONDS = 30;
    public const DEFAULT_CB_HEALTH_PROBE_SECONDS = 15;

    public const BINARY_FRAME_MAGIC = 'R20F';
    public const ERROR_CODE_PROVIDER_UNAVAILABLE = 'OWN20_PROVIDER_UNAVAILABLE';

    private string $mode;

    private ?string $endpoint;

    /** @var list<string> */
    private array $allowedHosts;

    private int $connectTimeoutMs;

    private int $syncTimeoutMs;

    private int $mediaPdfTimeoutMs;

    private int $maxRetries;

    /** @var array{client_cert_path?: ?string, client_key_path?: ?string, ca_bundle_path?: ?string} */
    private array $mtls;

    private CircuitBreaker $circuitBreaker;

    /** @var callable|null */
    private $transport;

    /** @var callable|null */
    private $dnsResolver;

    /**
     * @param list<string> $allowedHosts
     * @param array{client_cert_path?: ?string, client_key_path?: ?string, ca_bundle_path?: ?string} $mtls
     */
    public function __construct(
        string $mode = self::MODE_STANDALONE_L1,
        ?string $endpoint = null,
        array $allowedHosts = [],
        int $connectTimeoutMs = self::DEFAULT_CONNECT_TIMEOUT_MS,
        int $syncTimeoutMs = self::DEFAULT_SYNC_TIMEOUT_MS,
        int $mediaPdfTimeoutMs = self::DEFAULT_MEDIA_PDF_TIMEOUT_MS,
        int $maxRetries = self::DEFAULT_MAX_RETRIES,
        array $mtls = [],
        ?CircuitBreaker $circuitBreaker = null,
        ?callable $transport = null,
        ?callable $dnsResolver = null
    ) {
        if (!in_array($mode, [self::MODE_STANDALONE_L1, self::MODE_MTLS_SIDECAR, self::MODE_DEGRADED], true)) {
            throw new DomainException(
                sprintf('Unsupported adapter mode "%s".', $mode),
                'INVALID_ADAPTER_MODE',
                422,
                ['mode' => $mode]
            );
        }

        $this->mode = $mode;
        $this->endpoint = $endpoint !== null && trim($endpoint) !== '' ? trim($endpoint) : null;
        $this->allowedHosts = array_values(array_unique(array_filter(
            array_map(static fn (string $host): string => strtolower(trim($host)), $allowedHosts),
            static fn (string $host): bool => $host !== ''
        )));
        $this->connectTimeoutMs = max(100, $connectTimeoutMs);
        $this->syncTimeoutMs = max(100, $syncTimeoutMs);
        $this->mediaPdfTimeoutMs = max(1000, $mediaPdfTimeoutMs);
        $this->maxRetries = max(0, $maxRetries);
        $this->mtls = $mtls;
        $this->circuitBreaker = $circuitBreaker ?? new CircuitBreaker(
            self::DEFAULT_CB_FAILURE_THRESHOLD,
            self::DEFAULT_CB_OPEN_SECONDS,
            self::DEFAULT_CB_HEALTH_PROBE_SECONDS
        );
        $this->transport = $transport;
        $this->dnsResolver = $dnsResolver;
    }

    public function getMode(): string
    {
        return $this->mode;
    }

    public function getCircuitBreaker(): CircuitBreaker
    {
        return $this->circuitBreaker;
    }

    /**
     * Validate an HTTPS sidecar endpoint against SSRF, obfuscated IP, zone ID, and DNS rebinding attacks.
     *
     * @throws DomainException
     */
    public function validateEndpoint(?string $endpoint = null): void
    {
        $target = $endpoint !== null ? trim($endpoint) : ($this->endpoint ?? '');
        if ($target === '') {
            throw new DomainException(
                'Sidecar endpoint is required.',
                'INVALID_SIDECAR_ENDPOINT',
                422,
                ['field' => 'endpoint']
            );
        }

        if (preg_match('/[\x00-\x1F\x7F\s]/', $target) === 1) {
            throw new DomainException(
                'Sidecar endpoint contains invalid control or whitespace characters.',
                'SSRF_ENDPOINT_BLOCKED',
                422,
                ['endpoint' => $target]
            );
        }

        $parts = parse_url($target);
        if (!is_array($parts)) {
            throw new DomainException(
                'Sidecar endpoint URL is malformed.',
                'INVALID_SIDECAR_ENDPOINT',
                422,
                ['endpoint' => $target]
            );
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new DomainException(
                'Sidecar endpoint must use the https:// scheme.',
                'SSRF_SCHEME_BLOCKED',
                422,
                ['scheme' => $scheme]
            );
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new DomainException(
                'Sidecar endpoint must not contain embedded credentials.',
                'SSRF_USERINFO_BLOCKED',
                422
            );
        }

        $rawHost = (string) ($parts['host'] ?? '');
        if ($rawHost === '') {
            throw new DomainException(
                'Sidecar endpoint must include a valid host.',
                'INVALID_SIDECAR_ENDPOINT',
                422
            );
        }

        if (str_contains($rawHost, '%') || str_contains($target, '%25')) {
            throw new DomainException(
                'Sidecar endpoint host must not contain IPv6 zone identifiers.',
                'SSRF_ZONE_ID_BLOCKED',
                422,
                ['host' => $rawHost]
            );
        }

        $host = strtolower(trim($rawHost, '[]'));
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost') || $host === 'metadata.google.internal' || $host === 'metadata') {
            throw new DomainException(
                'Sidecar endpoint host is blocked by SSRF policy.',
                'SSRF_HOST_BLOCKED',
                422,
                ['host' => $rawHost]
            );
        }

        if ($this->isObfuscatedIpHost($host)) {
            throw new DomainException(
                'Sidecar endpoint uses an obfuscated IP literal.',
                'SSRF_OBFUSCATED_IP_BLOCKED',
                422,
                ['host' => $rawHost]
            );
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if (!$this->isPublicRoutableIp($host)) {
                throw new DomainException(
                    'Sidecar endpoint IP address is in a blocked private, loopback, link-local, or metadata range.',
                    'SSRF_IP_BLOCKED',
                    422,
                    ['ip' => $host]
                );
            }

            return;
        }

        if ($this->allowedHosts !== [] && !in_array($host, $this->allowedHosts, true)) {
            throw new DomainException(
                'Sidecar host is not in the configured allowlist.',
                'SSRF_HOST_NOT_ALLOWED',
                403
            );
        }

        $resolvedIps = $this->resolveHostIps($host);
        if ($resolvedIps === []) {
            throw new DomainException(
                'Sidecar endpoint hostname could not be resolved to any valid A/AAAA record.',
                'SSRF_DNS_RESOLUTION_FAILED',
                422,
                ['host' => $host]
            );
        }

        foreach ($resolvedIps as $resolvedIp) {
            if (!$this->isPublicRoutableIp($resolvedIp)) {
                throw new DomainException(
                    'Sidecar endpoint hostname resolved to a blocked IP range.',
                    'SSRF_DNS_IP_BLOCKED',
                    422,
                    ['host' => $host, 'resolved_ip' => $resolvedIp]
                );
            }
        }
    }

    /**
     * Validate required mTLS certificate paths for mTLS sidecar mode.
     *
     * @param array{client_cert_path?: ?string, client_key_path?: ?string, ca_bundle_path?: ?string}|null $mtls
     * @throws DomainException
     */
    public function validateMtlsConfig(?array $mtls = null): void
    {
        $config = $mtls ?? $this->mtls;
        $requiredKeys = ['client_cert_path', 'client_key_path', 'ca_bundle_path'];

        foreach ($requiredKeys as $key) {
            $path = $config[$key] ?? null;
            if (!is_string($path) || trim($path) === '') {
                throw new DomainException(
                    sprintf('Missing required mTLS configuration "%s".', $key),
                    'INVALID_MTLS_CONFIG',
                    422,
                    ['field' => $key]
                );
            }

            if (preg_match('/[\x00-\x1F\x7F]/', $path) === 1) {
                throw new DomainException(
                    sprintf('Invalid control characters in mTLS path "%s".', $key),
                    'INVALID_MTLS_CONFIG',
                    422,
                    ['field' => $key]
                );
            }

            if (!is_file($path) || !is_readable($path)) {
                throw new DomainException(
                    sprintf('mTLS file for "%s" does not exist or is not readable.', $key),
                    'MTLS_FILE_UNREADABLE',
                    422,
                    ['field' => $key]
                );
            }
        }
    }

    /**
     * Encode an envelope into a deterministic WebSocket binary frame:
     * 4-byte magic ("R20F") + uint32 big-endian payload length + uint32 big-endian CRC32 + UTF-8 JSON payload.
     *
     * @param array<string, mixed> $envelope
     * @throws DomainException
     */
    public function encodeBinaryFrame(array $envelope): string
    {
        try {
            $payload = json_encode($envelope, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $exception) {
            throw new DomainException(
                'Failed to encode binary frame JSON payload.',
                'BINARY_FRAME_ENCODE_ERROR',
                422,
                ['reason' => $exception->getMessage()],
                false,
                $exception
            );
        }

        $length = strlen($payload);
        $checksum = crc32($payload) & 0xFFFFFFFF;

        return self::BINARY_FRAME_MAGIC . pack('NN', $length, $checksum) . $payload;
    }

    /**
     * Decode and verify a deterministic R20F binary frame.
     *
     * @return array<string, mixed>
     * @throws DomainException
     */
    public function decodeBinaryFrame(string $binary): array
    {
        $totalLength = strlen($binary);
        if ($totalLength < 12) {
            throw new DomainException(
                'Binary frame is shorter than the 12-byte R20F header.',
                'BINARY_FRAME_TRUNCATED',
                422,
                ['bytes' => $totalLength]
            );
        }

        $magic = substr($binary, 0, 4);
        if ($magic !== self::BINARY_FRAME_MAGIC) {
            throw new DomainException(
                'Binary frame magic header mismatch.',
                'BINARY_FRAME_INVALID_MAGIC',
                422,
                ['expected' => self::BINARY_FRAME_MAGIC]
            );
        }

        $header = unpack('Nlength/Ncrc', substr($binary, 4, 8));
        if (!is_array($header) || !isset($header['length'], $header['crc'])) {
            throw new DomainException(
                'Failed to unpack binary frame header.',
                'BINARY_FRAME_INVALID_HEADER',
                422
            );
        }

        $expectedLength = (int) $header['length'];
        $expectedCrc = (int) $header['crc'];

        if ($totalLength !== 12 + $expectedLength) {
            throw new DomainException(
                'Binary frame payload length does not match header length.',
                'BINARY_FRAME_LENGTH_MISMATCH',
                422,
                [
                    'expected_length' => $expectedLength,
                    'actual_length' => $totalLength - 12,
                ]
            );
        }

        $payload = substr($binary, 12, $expectedLength);
        $actualCrc = crc32($payload) & 0xFFFFFFFF;
        if ($actualCrc !== $expectedCrc) {
            throw new DomainException(
                'Binary frame CRC32 checksum verification failed.',
                'BINARY_FRAME_CHECKSUM_MISMATCH',
                422,
                [
                    'expected_crc' => $expectedCrc,
                    'actual_crc' => $actualCrc,
                ]
            );
        }

        try {
            $decoded = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new DomainException(
                'Binary frame JSON payload could not be decoded.',
                'BINARY_FRAME_DECODE_ERROR',
                422,
                ['reason' => $exception->getMessage()],
                false,
                $exception
            );
        }

        if (!is_array($decoded)) {
            throw new DomainException(
                'Binary frame JSON payload must decode to an object or array.',
                'BINARY_FRAME_INVALID_PAYLOAD',
                422
            );
        }

        return $decoded;
    }

    /**
     * Build SES-2 compliant transport options.
     *
     * @param array<string, string> $extraHeaders
     * @return array<string, mixed>
     */
    public function buildTransportOptions(
        bool $isMediaPdf,
        string $correlationId,
        array $extraHeaders = []
    ): array {
        $headers = [
            'Accept' => 'application/json',
            'Content-Type' => 'application/json',
            'X-Correlation-ID' => $correlationId,
        ];

        foreach ($extraHeaders as $name => $value) {
            $cleanName = trim($name);
            if ($cleanName === '' || preg_match('/[\r\n\x00]/', $cleanName . $value) === 1) {
                continue;
            }
            $headers[$cleanName] = $value;
        }

        $options = [
            'mode' => $this->mode,
            'endpoint' => $this->endpoint,
            'connect_timeout_ms' => $this->connectTimeoutMs,
            'timeout_ms' => $isMediaPdf ? $this->mediaPdfTimeoutMs : $this->syncTimeoutMs,
            'max_retries' => $this->maxRetries,
            'verify_peer' => true,
            'verify_host' => 2,
            'headers' => $headers,
        ];

        if ($this->mode === self::MODE_MTLS_SIDECAR) {
            $options['mtls'] = [
                'client_cert_path' => $this->mtls['client_cert_path'] ?? null,
                'client_key_path' => $this->mtls['client_key_path'] ?? null,
                'ca_bundle_path' => $this->mtls['ca_bundle_path'] ?? null,
            ];
        }

        return $options;
    }

    /**
     * Build the canonical OWN20_PROVIDER_UNAVAILABLE error envelope.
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
        return [
            'code' => self::ERROR_CODE_PROVIDER_UNAVAILABLE,
            'error_code' => self::ERROR_CODE_PROVIDER_UNAVAILABLE,
            'retryable' => $retryable,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * Dispatch a recurring dunning request through the configured mode with circuit-breaker fallback.
     *
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public function dispatch(array $context, string $correlationId): array
    {
        $simulateOutage = (bool) ($context['simulate_provider_outage'] ?? false);
        if ($simulateOutage) {
            $this->circuitBreaker->recordFailure();

            return [
                'status' => 'degraded',
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->snapshotCircuitBreaker(),
            ];
        }

        if ($this->mode === self::MODE_STANDALONE_L1) {
            $frame = $this->encodeBinaryFrame([
                'correlation_id' => $correlationId,
                'mode' => self::MODE_STANDALONE_L1,
                'operation' => (string) ($context['operation'] ?? 'execute'),
            ]);

            return [
                'status' => 'ok',
                'mode' => self::MODE_STANDALONE_L1,
                'degraded_fallback_used' => false,
                'correlation_id' => $correlationId,
                'error_envelope' => null,
                'binary_frame_bytes' => strlen($frame),
                'circuit_breaker' => $this->snapshotCircuitBreaker(),
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'status' => 'degraded',
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->snapshotCircuitBreaker(),
            ];
        }

        if (!$this->circuitBreaker->canAttempt()) {
            return [
                'status' => 'degraded',
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->snapshotCircuitBreaker(),
            ];
        }

        $this->validateEndpoint();
        $this->validateMtlsConfig();

        $isMediaPdf = (bool) ($context['is_media_pdf'] ?? false);
        $options = $this->buildTransportOptions($isMediaPdf, $correlationId);
        $frame = $this->encodeBinaryFrame([
            'correlation_id' => $correlationId,
            'context' => $context,
        ]);

        $attempts = $this->maxRetries + 1;
        for ($attempt = 1; $attempt <= $attempts; $attempt++) {
            try {
                $response = $this->invokeTransport((string) $this->endpoint, $frame, $options);
                $httpStatus = (int) ($response['status'] ?? $response['http_status'] ?? 200);

                if ($httpStatus === 429 || $httpStatus >= 500) {
                    throw new DomainException(
                        sprintf('Sidecar returned retryable HTTP %d.', $httpStatus),
                        self::ERROR_CODE_PROVIDER_UNAVAILABLE,
                        503,
                        ['http_status' => $httpStatus],
                        true
                    );
                }

                if ($httpStatus >= 400) {
                    $this->circuitBreaker->recordFailure();

                    return [
                        'status' => 'degraded',
                        'mode' => self::MODE_DEGRADED,
                        'degraded_fallback_used' => true,
                        'correlation_id' => $correlationId,
                        'error_envelope' => $this->buildErrorEnvelope($correlationId, false, true),
                        'attempts' => $attempt,
                        'circuit_breaker' => $this->snapshotCircuitBreaker(),
                    ];
                }

                $this->circuitBreaker->recordSuccess();

                return [
                    'status' => 'ok',
                    'mode' => self::MODE_MTLS_SIDECAR,
                    'degraded_fallback_used' => false,
                    'correlation_id' => $correlationId,
                    'error_envelope' => null,
                    'attempts' => $attempt,
                    'sidecar_response' => $response,
                    'circuit_breaker' => $this->snapshotCircuitBreaker(),
                ];
            } catch (\Throwable) {
                $this->circuitBreaker->recordFailure();
                if (!$this->circuitBreaker->canAttempt()) {
                    break;
                }
            }
        }

        return [
            'status' => 'degraded',
            'mode' => self::MODE_DEGRADED,
            'degraded_fallback_used' => true,
            'correlation_id' => $correlationId,
            'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
            'circuit_breaker' => $this->snapshotCircuitBreaker(),
        ];
    }

    /**
     * Probe adapter and sidecar health.
     *
     * @return array<string, mixed>
     */
    public function probeHealth(string $correlationId): array
    {
        $cbSnapshot = $this->snapshotCircuitBreaker();

        if ($this->mode === self::MODE_STANDALONE_L1) {
            return [
                'status' => 'healthy',
                'mode' => self::MODE_STANDALONE_L1,
                'degraded_fallback_used' => false,
                'correlation_id' => $correlationId,
                'circuit_breaker' => $cbSnapshot,
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'status' => 'degraded',
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $cbSnapshot,
            ];
        }

        try {
            $this->validateEndpoint();
            $this->validateMtlsConfig();

            $healthEndpoint = rtrim((string) $this->endpoint, '/') . '/healthz';
            $options = $this->buildTransportOptions(false, $correlationId);
            $this->invokeTransport($healthEndpoint, '', $options);
            $this->circuitBreaker->recordSuccess();

            return [
                'status' => 'healthy',
                'mode' => self::MODE_MTLS_SIDECAR,
                'degraded_fallback_used' => false,
                'correlation_id' => $correlationId,
                'circuit_breaker' => $this->snapshotCircuitBreaker(),
            ];
        } catch (\Throwable) {
            $this->circuitBreaker->recordFailure();

            return [
                'status' => 'degraded',
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->snapshotCircuitBreaker(),
            ];
        }
    }

    /**
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    private function invokeTransport(string $url, string $binaryPayload, array $options): array
    {
        if ($this->transport !== null) {
            $result = ($this->transport)($url, $binaryPayload, $options);
            if (!is_array($result)) {
                throw new DomainException(
                    'Sidecar transport returned a non-array response.',
                    self::ERROR_CODE_PROVIDER_UNAVAILABLE,
                    503,
                    [],
                    true
                );
            }

            return $result;
        }

        $handle = curl_init($url);
        if ($handle === false) {
            throw new DomainException(
                'Failed to initialize cURL transport.',
                self::ERROR_CODE_PROVIDER_UNAVAILABLE,
                503,
                [],
                true
            );
        }

        $headerLines = [];
        /** @var array<string, string> $headers */
        $headers = is_array($options['headers'] ?? null) ? $options['headers'] : [];
        foreach ($headers as $key => $value) {
            $headerLines[] = $key . ': ' . $value;
        }

        curl_setopt($handle, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($handle, CURLOPT_CONNECTTIMEOUT_MS, (int) ($options['connect_timeout_ms'] ?? $this->connectTimeoutMs));
        curl_setopt($handle, CURLOPT_TIMEOUT_MS, (int) ($options['timeout_ms'] ?? $this->syncTimeoutMs));
        curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 2);
        curl_setopt($handle, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
        curl_setopt($handle, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
        curl_setopt($handle, CURLOPT_FOLLOWLOCATION, false);
        curl_setopt($handle, CURLOPT_HTTPHEADER, $headerLines);

        if ($binaryPayload !== '') {
            curl_setopt($handle, CURLOPT_POST, true);
            curl_setopt($handle, CURLOPT_POSTFIELDS, $binaryPayload);
        }

        if (isset($options['mtls']) && is_array($options['mtls'])) {
            if (is_string($options['mtls']['client_cert_path'] ?? null)) {
                curl_setopt($handle, CURLOPT_SSLCERT, $options['mtls']['client_cert_path']);
            }
            if (is_string($options['mtls']['client_key_path'] ?? null)) {
                curl_setopt($handle, CURLOPT_SSLKEY, $options['mtls']['client_key_path']);
            }
            if (is_string($options['mtls']['ca_bundle_path'] ?? null)) {
                curl_setopt($handle, CURLOPT_CAINFO, $options['mtls']['ca_bundle_path']);
            }
        }

        $raw = curl_exec($handle);
        $statusCode = (int) curl_getinfo($handle, CURLINFO_HTTP_CODE);
        $errorMessage = curl_error($handle);
        curl_close($handle);

        if (!is_string($raw) || $statusCode < 200 || $statusCode >= 300) {
            throw new DomainException(
                $errorMessage !== '' ? $errorMessage : sprintf('Sidecar returned HTTP %d.', $statusCode),
                self::ERROR_CODE_PROVIDER_UNAVAILABLE,
                503,
                ['http_status' => $statusCode],
                true
            );
        }

        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : ['raw' => $raw, 'http_status' => $statusCode];
    }

    /**
     * @return array<string, mixed>
     */
    private function snapshotCircuitBreaker(): array
    {
        return $this->circuitBreaker->getMetrics();
    }

    /**
     * Detect decimal, hex, octal, and short-form obfuscated IPv4 literals.
     */
    private function isObfuscatedIpHost(string $host): bool
    {
        if (preg_match('/^\d+$/', $host) === 1) {
            return true;
        }

        if (preg_match('/^0x[0-9a-f]+$/i', $host) === 1) {
            return true;
        }

        if (str_contains($host, '.')) {
            $parts = explode('.', $host);
            $allNumericLike = true;
            foreach ($parts as $part) {
                if ($part === '') {
                    return true;
                }
                if (preg_match('/^(0x[0-9a-f]+|0[0-7]+|\d+)$/i', $part) !== 1) {
                    $allNumericLike = false;
                    break;
                }
            }

            if ($allNumericLike) {
                if (count($parts) !== 4) {
                    return true;
                }

                foreach ($parts as $part) {
                    if (str_starts_with(strtolower($part), '0x')) {
                        return true;
                    }
                    if (strlen($part) > 1 && str_starts_with($part, '0')) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private function resolveHostIps(string $host): array
    {
        if ($this->dnsResolver !== null) {
            $resolved = ($this->dnsResolver)($host);
            if (!is_array($resolved)) {
                return [];
            }

            $ips = [];
            foreach ($resolved as $entry) {
                if (is_string($entry) && filter_var($entry, FILTER_VALIDATE_IP) !== false) {
                    $ips[] = $entry;
                } elseif (is_array($entry)) {
                    $candidate = $entry['ip'] ?? $entry['ipv6'] ?? null;
                    if (is_string($candidate) && filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
                        $ips[] = $candidate;
                    }
                }
            }

            return array_values(array_unique($ips));
        }

        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (!is_array($records)) {
            return [];
        }

        $ips = [];
        foreach ($records as $record) {
            if (is_string($record['ip'] ?? null)) {
                $ips[] = $record['ip'];
            }
            if (is_string($record['ipv6'] ?? null)) {
                $ips[] = $record['ipv6'];
            }
        }

        return array_values(array_unique($ips));
    }

    private function isPublicRoutableIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return $this->isPublicIpv4($ip);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return $this->isPublicIpv6($ip);
        }

        return false;
    }

    private function isPublicIpv4(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        $long = ip2long($ip);
        if ($long === false) {
            return false;
        }

        $unsigned = $long & 0xFFFFFFFF;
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
            $mask = (~((1 << (32 - $prefix)) - 1)) & 0xFFFFFFFF;
            if (($unsigned & $mask) === (($netLong & 0xFFFFFFFF) & $mask)) {
                return false;
            }
        }

        return true;
    }

    private function isPublicIpv6(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if (!is_string($packed) || strlen($packed) !== 16) {
            return false;
        }

        // Check IPv4-mapped IPv6 (::ffff:0:0/96) and IPv4-compatible IPv6 (::/96)
        $prefix12 = substr($packed, 0, 12);
        if ($prefix12 === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" || $prefix12 === str_repeat("\x00", 12)) {
            $ipv4Bytes = substr($packed, 12, 4);
            $embeddedIpv4 = @inet_ntop($ipv4Bytes);
            if ($embeddedIpv4 === '0.0.0.0' || $embeddedIpv4 === '0.0.0.1') {
                return false;
            }
            if (is_string($embeddedIpv4) && filter_var($embeddedIpv4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                return $this->isPublicIpv4($embeddedIpv4);
            }

            return false;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        $firstByte = ord($packed[0]);
        $secondByte = ord($packed[1]);

        // fc00::/7 (Unique Local Addresses, includes fd00:ec2::254 cloud metadata)
        if (($firstByte & 0xFE) === 0xFC) {
            return false;
        }

        // fe80::/10 (Link-Local)
        if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) {
            return false;
        }

        // ff00::/8 (Multicast)
        if ($firstByte === 0xFF) {
            return false;
        }

        return true;
    }
}
