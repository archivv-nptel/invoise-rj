<?php

declare(strict_types=1);

namespace Core\R26;

use InvalidArgumentException;
use RuntimeException;
use Throwable;

final class R26CrmDealToInvoiceAutoSyncAdapter
{
    public const MODE_STANDALONE_L1 = 'standalone_l1';
    public const MODE_MTLS_SIDECAR = 'mtls_sidecar';
    public const MODE_DEGRADED = 'degraded';

    public const ERROR_CODE_PROVIDER_UNAVAILABLE = 'OWN20_PROVIDER_UNAVAILABLE';

    private string $mode;
    private ?string $endpoint;
    /** @var list<string> */
    private array $allowedHosts;
    private int $connectTimeoutMs;
    private int $syncTimeoutMs;
    private int $maxRetries;
    /** @var array<string, mixed> */
    private array $mtls;
    private CircuitBreaker $circuitBreaker;
    /** @var callable|null */
    private $transport;
    /** @var callable|null */
    private $dnsResolver;

    /**
     * @param list<string> $allowedHosts
     * @param array<string, mixed> $mtls
     * @param callable|null $transport
     * @param callable|null $dnsResolver
     */
    public function __construct(
        string $mode = self::MODE_STANDALONE_L1,
        ?string $endpoint = null,
        array $allowedHosts = [],
        int $connectTimeoutMs = 500,
        int $syncTimeoutMs = 900,
        int $maxRetries = 3,
        array $mtls = [],
        ?CircuitBreaker $circuitBreaker = null,
        ?callable $transport = null,
        ?callable $dnsResolver = null
    ) {
        if (!in_array($mode, [self::MODE_STANDALONE_L1, self::MODE_MTLS_SIDECAR, self::MODE_DEGRADED], true)) {
            throw new InvalidArgumentException(sprintf('Unsupported adapter mode: %s', $mode));
        }

        $normalizedHosts = [];
        foreach ($allowedHosts as $host) {
            
            $trimmed = strtolower(trim($host));
            if ($trimmed !== '') {
                $normalizedHosts[] = $trimmed;
            }
        }

        $this->mode = $mode;
        $this->endpoint = $endpoint !== null ? trim($endpoint) : null;
        $this->allowedHosts = array_values(array_unique($normalizedHosts));
        $this->connectTimeoutMs = max(1, $connectTimeoutMs);
        $this->syncTimeoutMs = max(1, $syncTimeoutMs);
        $this->maxRetries = max(0, $maxRetries);
        $this->mtls = $mtls;
        $this->circuitBreaker = $circuitBreaker ?? new CircuitBreaker();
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
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    public function dispatch(array $context, string $correlationId): array
    {
        if ($this->mode === self::MODE_STANDALONE_L1) {
            return [
                'ok' => true,
                'mode' => self::MODE_STANDALONE_L1,
                'degraded_fallback_used' => false,
                'provider_unavailable' => false,
                'error_envelope' => null,
                'attempts' => 0,
                'http_status' => 200,
                'correlation_id' => $correlationId,
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'data' => $context,
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'ok' => false,
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'provider_unavailable' => true,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'attempts' => 0,
                'http_status' => 503,
                'correlation_id' => $correlationId,
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'data' => null,
            ];
        }

        $this->validateEndpoint();
        $this->validateMtlsConfig();

        if (!$this->circuitBreaker->canAttempt()) {
            return [
                'ok' => false,
                'mode' => self::MODE_MTLS_SIDECAR,
                'degraded_fallback_used' => true,
                'provider_unavailable' => true,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'attempts' => 0,
                'http_status' => 503,
                'correlation_id' => $correlationId,
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'data' => null,
            ];
        }

        $maxAttempts = $this->maxRetries + 1;
        $attempts = 0;
        $lastStatus = 503;

        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            $attempts = $attempt;
            try {
                $response = $this->invokeTransport(
                    'POST',
                    (string) $this->endpoint,
                    $context,
                    $correlationId
                );

                $httpStatus = (int) ($response['status'] ?? $response['http_status'] ?? 200);
                $lastStatus = $httpStatus;

                if ($httpStatus >= 200 && $httpStatus < 300) {
                    $this->circuitBreaker->recordSuccess();
                    $data = $response['data'] ?? $response['body'] ?? $response;
                    if (is_string($data)) {
                        $decodedBody = json_decode($data, true);
                        if (is_array($decodedBody)) {
                            $data = $decodedBody;
                        }
                    }

                    return [
                        'ok' => true,
                        'mode' => self::MODE_MTLS_SIDECAR,
                        'degraded_fallback_used' => false,
                        'provider_unavailable' => false,
                        'error_envelope' => null,
                        'attempts' => $attempts,
                        'http_status' => $httpStatus,
                        'correlation_id' => $correlationId,
                        'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                        'data' => is_array($data) ? $data : ['raw' => $data],
                    ];
                }

                if ($httpStatus >= 400 && $httpStatus < 500 && $httpStatus !== 429) {
                    return [
                        'ok' => false,
                        'mode' => self::MODE_MTLS_SIDECAR,
                        'degraded_fallback_used' => true,
                        'provider_unavailable' => false,
                        'error_envelope' => $this->buildErrorEnvelope($correlationId, false, true),
                        'attempts' => $attempts,
                        'http_status' => $httpStatus,
                        'correlation_id' => $correlationId,
                        'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                        'data' => null,
                    ];
                }

                $this->circuitBreaker->recordFailure();

                if ($attempt < $maxAttempts && $this->circuitBreaker->canAttempt()) {
                    continue;
                }

                break;
            } catch (Throwable) {
                $lastStatus = 503;
                $this->circuitBreaker->recordFailure();

                if ($attempt < $maxAttempts && $this->circuitBreaker->canAttempt()) {
                    continue;
                }

                break;
            }
        }

        return [
            'ok' => false,
            'mode' => self::MODE_MTLS_SIDECAR,
            'degraded_fallback_used' => true,
            'provider_unavailable' => true,
            'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
            'attempts' => $attempts,
            'http_status' => $lastStatus,
            'correlation_id' => $correlationId,
            'circuit_breaker' => $this->circuitBreaker->getMetrics(),
            'data' => null,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function probeHealth(string $correlationId): array
    {
        if ($this->mode === self::MODE_STANDALONE_L1) {
            return [
                'healthy' => true,
                'status' => 'ok',
                'mode' => self::MODE_STANDALONE_L1,
                'degraded_fallback_used' => false,
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'correlation_id' => $correlationId,
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'healthy' => false,
                'status' => 'degraded',
                'mode' => self::MODE_DEGRADED,
                'degraded_fallback_used' => true,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'correlation_id' => $correlationId,
            ];
        }

        if ($this->circuitBreaker->shouldRunHealthProbe()) {
            $this->circuitBreaker->markHealthProbeAttempted();
        }

        $this->validateEndpoint();
        $this->validateMtlsConfig();

        try {
            $healthUrl = rtrim((string) $this->endpoint, '/') . '/healthz';
            $response = $this->invokeTransport('GET', $healthUrl, [], $correlationId);
            $httpStatus = (int) ($response['status'] ?? $response['http_status'] ?? 200);

            if ($httpStatus >= 200 && $httpStatus < 300) {
                $this->circuitBreaker->recordSuccess();

                return [
                    'healthy' => true,
                    'status' => 'ok',
                    'mode' => self::MODE_MTLS_SIDECAR,
                    'degraded_fallback_used' => false,
                    'http_status' => $httpStatus,
                    'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                    'correlation_id' => $correlationId,
                ];
            }

            $this->circuitBreaker->recordFailure();

            return [
                'healthy' => false,
                'status' => 'degraded',
                'mode' => self::MODE_MTLS_SIDECAR,
                'degraded_fallback_used' => true,
                'http_status' => $httpStatus,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'correlation_id' => $correlationId,
            ];
        } catch (Throwable) {
            $this->circuitBreaker->recordFailure();

            return [
                'healthy' => false,
                'status' => 'degraded',
                'mode' => self::MODE_MTLS_SIDECAR,
                'degraded_fallback_used' => true,
                'http_status' => 503,
                'error_envelope' => $this->buildErrorEnvelope($correlationId, true, true),
                'circuit_breaker' => $this->circuitBreaker->getMetrics(),
                'correlation_id' => $correlationId,
            ];
        }
    }

    public function validateEndpoint(?string $endpoint = null): void
    {
        $target = $endpoint !== null ? trim($endpoint) : ($this->endpoint ?? '');
        if ($target === '') {
            throw new InvalidArgumentException('Sidecar endpoint must be a non-empty HTTPS URL.');
        }

        if (preg_match('/[\x00-\x1F\x7F\s]/', $target) === 1) {
            throw new InvalidArgumentException('Sidecar endpoint contains invalid whitespace or control characters.');
        }

        $parts = parse_url($target);
        if (!is_array($parts)) {
            throw new InvalidArgumentException('Sidecar endpoint URL is malformed.');
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new InvalidArgumentException('Sidecar endpoint must use the HTTPS scheme.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidArgumentException('Sidecar endpoint must not contain embedded userinfo credentials.');
        }

        $rawHost = (string) ($parts['host'] ?? '');
        if ($rawHost === '') {
            throw new InvalidArgumentException('Sidecar endpoint must contain a valid host.');
        }

        if (str_contains($rawHost, '%')) {
            throw new InvalidArgumentException('Sidecar endpoint host must not contain an IPv6 zone identifier.');
        }

        $host = rtrim(strtolower(trim($rawHost, '[]')), '.');
        if ($host === '' || str_contains($host, '%')) {
            throw new InvalidArgumentException('Sidecar endpoint host is invalid.');
        }

        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || $host === 'metadata.google.internal'
            || $host === 'metadata'
        ) {
            throw new InvalidArgumentException('Sidecar endpoint host is blocked by SSRF policy.');
        }

        if ($this->isObfuscatedIpHost($host)) {
            throw new InvalidArgumentException('Sidecar endpoint uses an obfuscated IP address format.');
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if ($this->isBlockedIp($host)) {
                throw new InvalidArgumentException('Sidecar endpoint IP address is blocked by SSRF policy.');
            }
        }

        if ($this->allowedHosts === [] || !$this->isHostAllowlisted($host)) {
            throw new InvalidArgumentException(sprintf('Sidecar endpoint host "%s" is not in the allowlist.', $host));
        }

        if (filter_var($host, FILTER_VALIDATE_IP) === false) {
            $resolvedIps = $this->resolveHostIps($host);

            if ($this->dnsResolver !== null && $resolvedIps === []) {
                throw new InvalidArgumentException(sprintf('DNS resolution returned no addresses for host "%s".', $host));
            }

            if ($this->dnsResolver === null && $this->transport === null && $resolvedIps === []) {
                throw new InvalidArgumentException(sprintf('Unable to resolve DNS addresses for host "%s".', $host));
            }

            foreach ($resolvedIps as $ip) {
                if ($this->isBlockedIp($ip)) {
                    throw new InvalidArgumentException('Sidecar endpoint resolved to a blocked IP address.');
                }
            }
        }
    }

    /**
     * @param array<string, mixed>|null $mtls
     */
    public function validateMtlsConfig(?array $mtls = null): void
    {
        $cfg = $mtls ?? $this->mtls;
        $requiredMap = [
            'cert' => ['cert', 'cert_path'],
            'key' => ['key', 'key_path'],
            'ca' => ['ca', 'ca_path'],
        ];

        foreach ($requiredMap as $label => $keys) {
            $path = null;
            foreach ($keys as $key) {
                if (isset($cfg[$key]) && is_string($cfg[$key]) && trim($cfg[$key]) !== '') {
                    $path = trim($cfg[$key]);
                    break;
                }
            }

            if ($path === null) {
                throw new InvalidArgumentException(sprintf('mTLS configuration is missing required "%s" file path.', $label));
            }

            if (!is_file($path) || !is_readable($path)) {
                throw new InvalidArgumentException(sprintf('mTLS "%s" file does not exist or is not readable.', $label));
            }
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function buildErrorEnvelope(
        string $correlationId,
        bool $retryable = true,
        bool $degradedFallbackUsed = true
    ): array {
        return [
            'error_code' => self::ERROR_CODE_PROVIDER_UNAVAILABLE,
            'retryable' => $retryable,
            'correlation_id' => $correlationId,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'mode' => $this->mode,
            'circuit_breaker' => $this->circuitBreaker->getMetrics(),
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function invokeTransport(string $method, string $url, array $payload, string $correlationId): array
    {
        if (preg_match('/[\r\n\0]/', $correlationId) === 1) {
            throw new InvalidArgumentException('Correlation ID contains invalid control characters.');
        }
        $options = [
            'connect_timeout_ms' => $this->connectTimeoutMs,
            'timeout_ms' => $this->syncTimeoutMs,
            'mtls' => $this->mtls,
            'headers' => [
                'Content-Type' => 'application/json',
                'Accept' => 'application/json',
                'X-Correlation-Id' => $correlationId,
            ],
        ];

        if ($this->transport !== null) {
            $result = ($this->transport)($method, $url, $payload, $options);
            if (!is_array($result)) {
                throw new RuntimeException('Sidecar transport returned a non-array response.');
            }

            return $result;
        }

        return $this->executeCurlRequest($method, $url, $payload, $options);
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    private function executeCurlRequest(string $method, string $url, array $payload, array $options): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL handle.');
        }

        $headers = [];
        if (is_array($options['headers'] ?? null)) {
            foreach ($options['headers'] as $name => $value) {
                $headers[] = sprintf('%s: %s', (string) $name, (string) $value);
            }
        }

        $cert = (string) ($this->mtls['cert'] ?? $this->mtls['cert_path'] ?? '');
        $key = (string) ($this->mtls['key'] ?? $this->mtls['key_path'] ?? '');
        $ca = (string) ($this->mtls['ca'] ?? $this->mtls['ca_path'] ?? '');

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => strtoupper($method),
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CONNECTTIMEOUT_MS => $this->connectTimeoutMs,
            CURLOPT_TIMEOUT_MS => $this->syncTimeoutMs,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLCERT => $cert,
            CURLOPT_SSLKEY => $key,
            CURLOPT_CAINFO => $ca,
        ]);

        if (strtoupper($method) !== 'GET') {
            $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($encoded === false) {
                curl_close($ch);
                throw new RuntimeException('Failed to encode sidecar request payload as JSON.');
            }
            curl_setopt($ch, CURLOPT_POSTFIELDS, $encoded);
        }

        $rawBody = curl_exec($ch);
        $httpStatus = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $errorNo = curl_errno($ch);
        $errorMessage = curl_error($ch);
        curl_close($ch);

        if ($rawBody === false || $errorNo !== 0) {
            throw new RuntimeException(sprintf('Sidecar transport error (%d): %s', $errorNo, $errorMessage));
        }

        $decoded = is_string($rawBody) && $rawBody !== '' ? json_decode($rawBody, true) : null;

        return [
            'status' => $httpStatus,
            'http_status' => $httpStatus,
            'body' => is_array($decoded) ? $decoded : $rawBody,
            'data' => is_array($decoded) ? $decoded : null,
        ];
    }

    private function isHostAllowlisted(string $host): bool
    {
        foreach ($this->allowedHosts as $allowed) {
            if ($host === $allowed) {
                return true;
            }
            if (str_starts_with($allowed, '*.')) {
                $suffix = substr($allowed, 1);
                if (str_ends_with($host, $suffix) && strlen($host) > strlen($suffix)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isObfuscatedIpHost(string $host): bool
    {
        if (preg_match('/^\d+$/', $host) === 1) {
            return true;
        }

        if (preg_match('/^0x[0-9a-f]+$/i', $host) === 1) {
            return true;
        }

        if (preg_match('/^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$/i', $host) === 1) {
            $segments = explode('.', $host);
            if (count($segments) < 4) {
                return true;
            }
            foreach ($segments as $segment) {
                if (stripos($segment, '0x') === 0) {
                    return true;
                }
                if (strlen($segment) > 1 && str_starts_with($segment, '0')) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isBlockedIp(string $ip): bool
    {
        if (str_contains($ip, '%')) {
            return true;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return true;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                return true;
            }

            $long = ip2long($ip);
            if ($long === false) {
                return true;
            }

            $unsigned = (int) sprintf('%u', $long);

            // CGNAT 100.64.0.0/10
            if (($unsigned & 0xFFC00000) === 0x64400000) {
                return true;
            }
            // Link-local & cloud metadata 169.254.0.0/16
            if (($unsigned & 0xFFFF0000) === 0xA9FE0000) {
                return true;
            }
            // Loopback 127.0.0.0/8
            if (($unsigned & 0xFF000000) === 0x7F000000) {
                return true;
            }
            // Benchmarking 198.18.0.0/15
            if (($unsigned & 0xFFFE0000) === 0xC6120000) {
                return true;
            }

            return false;
        }

        $packed = @inet_pton($ip);
        if (!is_string($packed) || strlen($packed) !== 16) {
            return true;
        }

        // Unspecified :: and Loopback ::1
        if ($packed === str_repeat("\x00", 16) || $packed === str_repeat("\x00", 15) . "\x01") {
            return true;
        }

        // IPv4-mapped IPv6 ::ffff:0:0/96
        if (substr($packed, 0, 12) === str_repeat("\x00", 10) . "\xff\xff") {
            $mappedIpv4 = inet_ntop(substr($packed, 12, 4));

            return !is_string($mappedIpv4) || $this->isBlockedIp($mappedIpv4);
        }

        // IPv4-compatible IPv6 ::/96
        if (substr($packed, 0, 12) === str_repeat("\x00", 12)) {
            $compatIpv4 = inet_ntop(substr($packed, 12, 4));

            return !is_string($compatIpv4) || $this->isBlockedIp($compatIpv4);
        }

        $firstByte = ord($packed[0]);
        $secondByte = ord($packed[1]);

        // IPv6 Unique Local Address (ULA) fc00::/7
        if (($firstByte & 0xFE) === 0xFC) {
            return true;
        }

        // IPv6 Link-Local fe80::/10
        if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) {
            return true;
        }

        // IPv6 Multicast ff00::/8
        if ($firstByte === 0xFF) {
            return true;
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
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
                if (is_string($entry) && trim($entry) !== '') {
                    $ips[] = trim($entry);
                }
            }

            return array_values(array_unique($ips));
        }

        $ips = [];
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (is_array($records)) {
            foreach ($records as $record) {
                if (isset($record['ip']) && is_string($record['ip'])) {
                    $ips[] = $record['ip'];
                }
                if (isset($record['ipv6']) && is_string($record['ipv6'])) {
                    $ips[] = $record['ipv6'];
                }
            }
        }

        if ($ips === []) {
            $ipv4s = @gethostbynamel($host);
            if (is_array($ipv4s)) {
                foreach ($ipv4s as $ipv4) {
                    if ($ipv4 !== '') {
                        $ips[] = $ipv4;
                    }
                }
            }
        }

        return array_values(array_unique($ips));
    }
}
