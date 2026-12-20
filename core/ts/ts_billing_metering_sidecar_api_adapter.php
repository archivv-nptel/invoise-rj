<?php

declare(strict_types=1);

namespace Core\Ts;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use Throwable;

/**
 * [SES-2] Sidecar mTLS boundary adapter for Go gRPC/HTTP2 sidecar `einvoice-svc`.
 */
final class TsBillingMeteringSidecarApiAdapter
{
    public const CONNECT_TIMEOUT_MS = 1500;
    public const SYNC_TIMEOUT_MS = 5000;
    public const MEDIA_PDF_TIMEOUT_MS = 30000;
    public const MAX_RETRIES = 3;
    public const ERROR_CODE_UNAVAILABLE = 'OWN20_PROVIDER_UNAVAILABLE';

    private string $endpoint;
    private string $mode;

    /** @var array<int, string> */
    private array $allowedHosts;

    private string $certPath;
    private string $keyPath;
    private string $caPath;
    private bool $requireMtls;
    private int $connectTimeoutMs;
    private int $syncTimeoutMs;
    private int $mediaPdfTimeoutMs;
    private int $maxRetries;
    private int $baseBackoffMs;
    private CircuitBreaker $circuitBreaker;

    /** @var (callable(string, string, array<string, string>, ?string, array<string, mixed>): array{status: int, body: string})|null */
    private $transport;

    /** @var (callable(int): void)|null */
    private $sleeper;

    private ?ClientInterface $httpClient = null;

    /**
     * @param array<string, mixed> $config
     * @param CircuitBreaker|null $circuitBreaker
     * @param (callable(string, string, array<string, string>, ?string, array<string, mixed>): array{status: int, body: string})|null $transport
     * @param (callable(int): void)|null $sleeper
     */
    public function __construct(
        array $config = [],
        ?CircuitBreaker $circuitBreaker = null,
        ?callable $transport = null,
        ?callable $sleeper = null
    ) {
        $this->endpoint = trim((string) ($config['endpoint'] ?? ''));

        $mode = strtolower(trim((string) ($config['mode'] ?? 'standalone_l1')));
        if (!in_array($mode, ['standalone_l1', 'mtls_sidecar', 'degraded'], true)) {
            $mode = 'standalone_l1';
        }
        $this->mode = $mode;

        $rawAllowedHosts = $config['allowed_hosts'] ?? [];
        if (is_string($rawAllowedHosts)) {
            $rawAllowedHosts = array_filter(array_map('trim', explode(',', $rawAllowedHosts)));
        }
        $this->allowedHosts = [];
        if (is_array($rawAllowedHosts)) {
            foreach ($rawAllowedHosts as $host) {
                $normalized = $this->normalizeHost((string) $host);
                if ($normalized !== '') {
                    $this->allowedHosts[] = $normalized;
                }
            }
        }

        $this->certPath = trim((string) ($config['cert_path'] ?? ''));
        $this->keyPath = trim((string) ($config['key_path'] ?? ''));
        $this->caPath = trim((string) ($config['ca_path'] ?? ''));
        $this->requireMtls = (bool) ($config['require_mtls'] ?? false);

        $this->connectTimeoutMs = max(1, (int) ($config['connect_timeout_ms'] ?? self::CONNECT_TIMEOUT_MS));
        $this->syncTimeoutMs = max(1, (int) ($config['sync_timeout_ms'] ?? self::SYNC_TIMEOUT_MS));
        $this->mediaPdfTimeoutMs = max(1, (int) ($config['media_pdf_timeout_ms'] ?? self::MEDIA_PDF_TIMEOUT_MS));
        $this->maxRetries = max(0, (int) ($config['max_retries'] ?? self::MAX_RETRIES));
        $this->baseBackoffMs = max(1, (int) ($config['base_backoff_ms'] ?? 100));

        $this->circuitBreaker = $circuitBreaker ?? new CircuitBreaker();
        $this->transport = $transport;
        $this->sleeper = $sleeper;
    }

    /**
     * Strict SSRF and scheme boundary validator for sidecar endpoints.
     *
     * @throws DomainException
     */
    public function validateEndpoint(string $url): void
    {
        $trimmed = trim($url);
        if ($trimmed === '') {
            throw new DomainException(
                'Sidecar endpoint URL must not be empty.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['reason' => 'empty_endpoint'],
                false
            );
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            throw new DomainException(
                'Sidecar endpoint URL contains illegal control characters.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['reason' => 'control_characters'],
                false
            );
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed)) {
            throw new DomainException(
                'Sidecar endpoint URL is malformed.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['reason' => 'malformed_url'],
                false
            );
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new DomainException(
                'Sidecar endpoint URL must use the https scheme.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['scheme' => $scheme],
                false
            );
        }

        if (isset($parsed['user']) || isset($parsed['pass'])) {
            throw new DomainException(
                'Sidecar endpoint URL must not contain embedded credentials.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['reason' => 'embedded_credentials'],
                false
            );
        }

        $rawHost = (string) ($parsed['host'] ?? '');
        $host = $this->normalizeHost($rawHost);
        if ($host === '') {
            throw new DomainException(
                'Sidecar endpoint URL is missing a valid host.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['reason' => 'missing_host'],
                false
            );
        }

        // Unconditionally block known cloud instance metadata targets.
        if (in_array($host, ['169.254.169.254', 'fd00:ec2::254', 'metadata.google.internal'], true)) {
            throw new DomainException(
                'Cloud metadata endpoint access is strictly prohibited.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['host' => $host, 'reason' => 'cloud_metadata'],
                false
            );
        }

        if (in_array($host, $this->allowedHosts, true)) {
            return;
        }

        if ($this->isRestrictedHostname($host) || $this->isRestrictedIpAddress($host)) {
            throw new DomainException(
                'Sidecar endpoint host violates SSRF network boundary policy.',
                'SSRF_BOUNDARY_VIOLATION',
                400,
                ['host' => $host, 'reason' => 'restricted_network'],
                false
            );
        }
    }

    /**
     * Validates mTLS certificate, private key, and CA bundle paths.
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
                if (!$this->requireMtls) {
                    continue;
                }
                throw new DomainException(
                    sprintf('Required mTLS configuration path "%s" is empty.', $field),
                    'MTLS_CONFIGURATION_INVALID',
                    502,
                    ['field' => $field, 'reason' => 'empty_path'],
                    false
                );
            }

            if (str_contains($path, "\0") || preg_match('#(^|[\\\\/])\.\.([\\\\/]|$)#', $path) === 1) {
                throw new DomainException(
                    sprintf('mTLS configuration path "%s" contains invalid traversal segments.', $field),
                    'MTLS_CONFIGURATION_INVALID',
                    502,
                    ['field' => $field, 'reason' => 'path_traversal'],
                    false
                );
            }

            if (!is_file($path) || !is_readable($path)) {
                throw new DomainException(
                    sprintf('mTLS configuration file for "%s" does not exist or is not readable.', $field),
                    'MTLS_CONFIGURATION_INVALID',
                    502,
                    ['field' => $field, 'reason' => 'unreadable_file'],
                    false
                );
            }
        }
    }

    /**
     * Dispatches a billing & metering execution context to the sidecar boundary.
     *
     * @param array<string, mixed> $context
     * @return array{
     *     ok: bool,
     *     degraded_fallback_used: bool,
     *     sidecar_result: array<string, mixed>|null,
     *     error_envelope: array<string, mixed>|null
     * }
     * @throws DomainException
     */
    public function dispatch(array $context, string $correlationId, bool $isMediaPdf = false): array
    {
        if (preg_match('/[\x00-\x1F\x7F]/', $correlationId) === 1 || strlen($correlationId) > 64) {
            throw new DomainException(
                'Invalid correlation_id header value.',
                'INVALID_HEADER',
                422,
                ['header' => 'X-Correlation-Id']
            );
        }

        if ($this->mode === 'standalone_l1' && $this->endpoint === '') {
            return [
                'ok' => true,
                'degraded_fallback_used' => false,
                'sidecar_result' => [
                    'mode' => 'standalone_l1',
                    'engine' => 'local_kernel',
                ],
                'error_envelope' => null,
            ];
        }

        if ($this->mode === 'degraded') {
            $this->circuitBreaker->recordFailure();

            return [
                'ok' => false,
                'degraded_fallback_used' => true,
                'sidecar_result' => null,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
            ];
        }

        $this->validateEndpoint($this->endpoint);
        $this->validateMtlsConfig();

        if (!$this->circuitBreaker->canAttempt()) {
            if ($this->circuitBreaker->shouldRunHealthProbe()) {
                $this->circuitBreaker->markHealthProbeAttempted();
                $probe = $this->probeHealth($correlationId);
                if (!$probe['ok']) {
                    return [
                        'ok' => false,
                        'degraded_fallback_used' => true,
                        'sidecar_result' => null,
                        'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                    ];
                }
            } else {
                return [
                    'ok' => false,
                    'degraded_fallback_used' => true,
                    'sidecar_result' => null,
                    'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                ];
            }
        }

        $url = rtrim($this->endpoint, '/') . '/v1/execute';
        $headers = [
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
            'X-Correlation-Id' => $correlationId,
            'X-Schema-Version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'X-Feature-Owner' => TsBillingMeteringSidecarApiSchema::OWNER,
        ];

        $body = json_encode($context, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        $timeoutMs = $isMediaPdf ? $this->mediaPdfTimeoutMs : $this->syncTimeoutMs;
        $options = $this->buildTransportOptions($timeoutMs);

        $totalAttempts = 1 + $this->maxRetries;
        for ($attempt = 0; $attempt < $totalAttempts; $attempt++) {
            try {
                $response = $this->sendRequest('POST', $url, $headers, $body, $options);
                $status = $response['status'];

                if ($status >= 200 && $status < 300) {
                    $this->circuitBreaker->recordSuccess();

                    return [
                        'ok' => true,
                        'degraded_fallback_used' => false,
                        'sidecar_result' => $this->decodeSidecarBody($response['body']),
                        'error_envelope' => null,
                    ];
                }

                $retryableStatus = ($status === 429 || $status >= 500);
                if (!$retryableStatus) {
                    break;
                }
            } catch (Throwable) {
                // Retryable transport failure; fall through to backoff check.
            }

            if ($attempt < $this->maxRetries) {
                $this->backoffSleep($attempt);
            }
        }

        $this->circuitBreaker->recordFailure();

        return [
            'ok' => false,
            'degraded_fallback_used' => true,
            'sidecar_result' => null,
            'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
        ];
    }

    /**
     * Probes sidecar `/healthz` endpoint using connect (1500ms) and sync (5000ms) timeouts.
     *
     * @return array{ok: bool, status: int, correlation_id: string, mode?: string}
     * @throws DomainException
     */
    public function probeHealth(string $correlationId): array
    {
        if ($this->mode === 'standalone_l1' && $this->endpoint === '') {
            return [
                'ok' => true,
                'status' => 200,
                'correlation_id' => $correlationId,
                'mode' => 'standalone_l1',
            ];
        }

        $this->validateEndpoint($this->endpoint);
        $this->validateMtlsConfig();

        $url = rtrim($this->endpoint, '/') . '/healthz';
        $headers = [
            'Accept' => 'application/json',
            'X-Correlation-Id' => $correlationId,
            'X-Schema-Version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'X-Feature-Owner' => TsBillingMeteringSidecarApiSchema::OWNER,
        ];
        $options = $this->buildTransportOptions($this->syncTimeoutMs);

        try {
            $response = $this->sendRequest('GET', $url, $headers, null, $options);
            $status = $response['status'];
            if ($status >= 200 && $status < 300) {
                $this->circuitBreaker->recordSuccess();

                return [
                    'ok' => true,
                    'status' => $status,
                    'correlation_id' => $correlationId,
                ];
            }

            return [
                'ok' => false,
                'status' => $status,
                'correlation_id' => $correlationId,
            ];
        } catch (Throwable) {
            return [
                'ok' => false,
                'status' => 0,
                'correlation_id' => $correlationId,
            ];
        }
    }

    public function getCircuitBreaker(): CircuitBreaker
    {
        return $this->circuitBreaker;
    }

    /**
     * Builds the canonical degraded fallback error envelope.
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
            'code' => self::ERROR_CODE_UNAVAILABLE,
            'retryable' => $retryable,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function buildTransportOptions(int $timeoutMs): array
    {
        $options = [
            'connect_timeout' => $this->connectTimeoutMs / 1000.0,
            'timeout' => $timeoutMs / 1000.0,
            'http_errors' => false,
            'allow_redirects' => false,
            'verify' => $this->caPath !== '' ? $this->caPath : true,
        ];

        if ($this->requireMtls || ($this->certPath !== '' && $this->keyPath !== '')) {
            $options['cert'] = $this->certPath;
            $options['ssl_key'] = $this->keyPath;
        }

        return $options;
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed> $options
     * @return array{status: int, body: string}
     */
    private function sendRequest(
        string $method,
        string $url,
        array $headers,
        ?string $body,
        array $options
    ): array {
        if ($this->transport !== null) {
            /** @var array{status: int, body: string} $result */
            $result = ($this->transport)($method, $url, $headers, $body, $options);

            return [
                'status' => $result['status'],
                'body' => $result['body'],
            ];
        }

        $client = $this->httpClient ??= new Client();
        $requestOptions = $options;
        $requestOptions['headers'] = $headers;
        if ($body !== null) {
            $requestOptions['body'] = $body;
        }

        $response = $client->request($method, $url, $requestOptions);

        return [
            'status' => $response->getStatusCode(),
            'body' => (string) $response->getBody(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeSidecarBody(string $body): array
    {
        $trimmed = trim($body);
        if ($trimmed === '') {
            return [];
        }

        $decoded = json_decode($trimmed, true);
        if (is_array($decoded)) {
            return $decoded;
        }

        return ['raw_body' => $body];
    }

    private function backoffSleep(int $attempt): void
    {
        $exponentialMs = $this->baseBackoffMs * (1 << $attempt);
        $cappedMs = min($exponentialMs, 5000);
        $jitterMs = random_int(0, max(1, (int) floor($cappedMs / 2)));
        $delayMs = $cappedMs + $jitterMs;

        if ($this->sleeper !== null) {
            ($this->sleeper)($delayMs);

            return;
        }

        usleep($delayMs * 1000);
    }

    private function normalizeHost(string $host): string
    {
        $normalized = strtolower(trim($host));
        if (str_starts_with($normalized, '[') && str_ends_with($normalized, ']')) {
            $normalized = substr($normalized, 1, -1);
        }

        return rtrim($normalized, '.');
    }

    private function isRestrictedHostname(string $host): bool
    {
        if (preg_match('/^(0x[0-9a-f]+|\d+)$/i', $host) === 1) {
            return true;
        }
        if (in_array($host, ['localhost', 'localhost.localdomain', 'ip6-localhost', 'ip6-loopback', 'metadata'], true)) {
            return true;
        }

        return str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal');
    }

    private function isRestrictedIpAddress(string $host): bool
    {
        $packed = @inet_pton($host);
        if ($packed === false) {
            return false;
        }

        $length = strlen($packed);
        if ($length === 4) {
            return $this->isRestrictedIpv4Binary($packed);
        }

        if ($length === 16) {
            return $this->isRestrictedIpv6Binary($packed);
        }

        return true;
    }

    private function isRestrictedIpv4Binary(string $packed): bool
    {
        $unpacked = unpack('N', $packed);
        if (!is_array($unpacked) || !isset($unpacked[1])) {
            return true;
        }

        $ip = (int) $unpacked[1];
        $cidrs = [
            ['0.0.0.0', 8],       // Unspecified
            ['10.0.0.0', 8],      // RFC1918
            ['100.64.0.0', 10],   // CGNAT
            ['127.0.0.0', 8],     // Loopback
            ['169.254.0.0', 16],  // Link-local & cloud metadata
            ['172.16.0.0', 12],   // RFC1918
            ['192.168.0.0', 16],  // RFC1918
            ['198.18.0.0', 15],   // Benchmarking
            ['224.0.0.0', 4],     // Multicast
            ['240.0.0.0', 4],     // Reserved
        ];

        foreach ($cidrs as [$network, $prefix]) {
            $netLong = ip2long($network);
            if ($netLong === false) {
                continue;
            }
            $mask = ~0 << (32 - $prefix);
            if (($ip & $mask) === ($netLong & $mask)) {
                return true;
            }
        }

        return false;
    }

    private function isRestrictedIpv6Binary(string $packed): bool
    {
        // Unspecified (::) and Loopback (::1)
        if ($packed === str_repeat("\x00", 16) || $packed === str_repeat("\x00", 15) . "\x01") {
            return true;
        }

        // IPv4-mapped IPv6 (::ffff:0:0/96)
        if (str_starts_with($packed, str_repeat("\x00", 10) . "\xff\xff")) {
            return $this->isRestrictedIpv4Binary(substr($packed, 12, 4));
        }

        $firstByte = ord($packed[0]);
        $secondByte = ord($packed[1]);

        // Unique local addresses fc00::/7 (includes fd00:ec2::254)
        if (($firstByte & 0xFE) === 0xFC) {
            return true;
        }

        // Link-local unicast fe80::/10
        if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) {
            return true;
        }

        return false;
    }
}
