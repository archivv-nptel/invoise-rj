<?php

declare(strict_types=1);

namespace Core\Client;

use InvalidArgumentException;
use JsonException;
use Throwable;

final class ClientSelfServicePaymentPortalsAdapter
{
    public const MODE_STANDALONE_L1 = 'standalone_l1';
    public const MODE_MTLS_SIDECAR = 'mtls_sidecar';
    public const MODE_DEGRADED = 'degraded_fallback';
    public const ERROR_PROVIDER_UNAVAILABLE = 'OWN20_PROVIDER_UNAVAILABLE';

    /** @var list<string> */
    private const BLOCKED_HOSTNAMES = [
        'localhost',
        'localhost.localdomain',
        'ip6-localhost',
        'ip6-loopback',
        'metadata',
        'metadata.google.internal',
        'metadata.goog',
    ];

    private string $mode;
    private ?string $endpoint;
    /** @var list<string> */
    private array $allowedHosts;
    /** @var array<string, mixed>|null */
    private ?array $mtlsConfig;
    private CircuitBreaker $circuitBreaker;
    private int $maxRetries;
    private int $baseBackoffMs;
    /** @var callable|null */
    private $httpClient;
    /** @var callable|null */
    private $hostResolver;
    /** @var callable */
    private $sleeper;

    /**
     * @param list<string> $allowedHosts
     * @param array<string, mixed>|null $mtlsConfig
     * @param (callable(string, string, array<string, string>, ?string, array<string, mixed>): array<string, mixed>)|null $httpClient
     * @param (callable(string): list<string>)|null $hostResolver
     * @param (callable(int): void)|null $sleeper
     */
    public function __construct(
        string $mode = self::MODE_STANDALONE_L1,
        ?string $endpoint = null,
        array $allowedHosts = [],
        ?array $mtlsConfig = null,
        ?CircuitBreaker $circuitBreaker = null,
        int $maxRetries = 2,
        int $baseBackoffMs = 50,
        ?callable $httpClient = null,
        ?callable $hostResolver = null,
        ?callable $sleeper = null
    ) {
        if (!in_array($mode, [self::MODE_STANDALONE_L1, self::MODE_MTLS_SIDECAR, self::MODE_DEGRADED], true)) {
            throw new InvalidArgumentException(sprintf('Unsupported adapter mode "%s".', $mode));
        }
        if ($maxRetries < 0) {
            throw new InvalidArgumentException('maxRetries must be non-negative.');
        }
        if ($baseBackoffMs < 0) {
            throw new InvalidArgumentException('baseBackoffMs must be non-negative.');
        }

        $this->mode = $mode;
        $this->endpoint = $endpoint;
        $this->allowedHosts = $allowedHosts;
        $this->mtlsConfig = $mtlsConfig;
        $this->circuitBreaker = $circuitBreaker ?? new CircuitBreaker();
        $this->maxRetries = $maxRetries;
        $this->baseBackoffMs = $baseBackoffMs;
        $this->httpClient = $httpClient;
        $this->hostResolver = $hostResolver;
        $this->sleeper = $sleeper ?? static function (int $milliseconds): void {
            if ($milliseconds > 0) {
                usleep($milliseconds * 1000);
            }
        };
    }

    public function getMode(): string
    {
        return $this->mode;
    }

    public function getCircuitBreaker(): CircuitBreaker
    {
        return $this->circuitBreaker;
    }

    public function validateEndpoint(?string $endpoint = null): void
    {
        $target = $endpoint ?? $this->endpoint;
        if ($target === null || trim($target) === '') {
            throw new InvalidArgumentException('Sidecar endpoint URL must be a non-empty HTTPS URL.');
        }

        if (preg_match('/[\r\n\0]/', $target) === 1) {
            throw new InvalidArgumentException('Sidecar endpoint URL must not contain control characters.');
        }

        $parsed = parse_url($target);
        if (!is_array($parsed)) {
            throw new InvalidArgumentException('Sidecar endpoint URL is malformed.');
        }

        $scheme = isset($parsed['scheme']) ? strtolower($parsed['scheme']) : '';
        if ($scheme !== 'https') {
            throw new InvalidArgumentException('Sidecar endpoint URL must use the HTTPS scheme.');
        }

        if (isset($parsed['user']) || isset($parsed['pass'])) {
            throw new InvalidArgumentException('Sidecar endpoint URL must not embed credentials.');
        }

        $rawHost = $parsed['host'] ?? '';
        if ($rawHost === '') {
            throw new InvalidArgumentException('Sidecar endpoint URL must specify a host.');
        }

        $normalizedHost = $this->normalizeHost($rawHost);
        if ($normalizedHost === '') {
            throw new InvalidArgumentException('Sidecar endpoint host is empty after normalization.');
        }

        if (in_array($normalizedHost, self::BLOCKED_HOSTNAMES, true) || str_ends_with($normalizedHost, '.localhost')) {
            throw new InvalidArgumentException('Sidecar endpoint host is blocked (loopback or metadata).');
        }

        if ($this->isDisallowedIp($normalizedHost)) {
            throw new InvalidArgumentException('Sidecar endpoint IP address is in a blocked range.');
        }

        if ($this->allowedHosts === []) {
            throw new InvalidArgumentException('allowedHosts must be non-empty for fail-closed endpoint validation.');
        }

        $normalizedAllowed = [];
        foreach ($this->allowedHosts as $allowedHost) {
            $cleanAllowed = $this->normalizeHost($allowedHost);
            if ($cleanAllowed !== '') {
                $normalizedAllowed[] = $cleanAllowed;
            }
        }

        if (!in_array($normalizedHost, $normalizedAllowed, true)) {
            throw new InvalidArgumentException(
                sprintf('Sidecar endpoint host "%s" is not in the configured allowlist.', $normalizedHost)
            );
        }

        if ($this->hostResolver !== null) {
            $resolvedIps = ($this->hostResolver)($normalizedHost);
            if ($resolvedIps === []) {
                throw new InvalidArgumentException(
                    sprintf('Failed to resolve sidecar endpoint host "%s".', $normalizedHost)
                );
            }

            foreach ($resolvedIps as $ip) {
                if ($this->isDisallowedIp($ip)) {
                    throw new InvalidArgumentException(
                        sprintf('Resolved IP address for host "%s" is in a blocked range.', $normalizedHost)
                    );
                }
            }
        }
    }

    /**
     * @param array<string, mixed>|null $mtls
     */
    public function validateMtlsConfig(?array $mtls = null): void
    {
        $config = $mtls ?? $this->mtlsConfig;
        if ($config === null) {
            throw new InvalidArgumentException('mTLS configuration is required for sidecar mode.');
        }

        foreach (['cert_path', 'key_path', 'ca_path'] as $requiredKey) {
            $value = $config[$requiredKey] ?? null;
            if (!is_string($value) || trim($value) === '' || preg_match('/[\r\n\0]/', $value) === 1) {
                throw new InvalidArgumentException(
                    sprintf('mTLS configuration field "%s" must be a non-empty path string.', $requiredKey)
                );
            }
        }

        if (($config['verify_peer'] ?? true) === false || ($config['verify_peer_name'] ?? true) === false) {
            throw new InvalidArgumentException('mTLS peer verification cannot be disabled.');
        }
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
                'status_code' => 200,
                'data' => [
                    'accepted' => true,
                    'mode' => self::MODE_STANDALONE_L1,
                ],
                'correlation_id' => $correlationId,
                'attempts' => 1,
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return $this->buildErrorEnvelope($correlationId, true, true);
        }

        $this->validateEndpoint();
        $this->validateMtlsConfig();

        if (!$this->circuitBreaker->canAttempt()) {
            return $this->buildErrorEnvelope($correlationId, true, true);
        }

        if ($this->httpClient === null || $this->endpoint === null) {
            $this->circuitBreaker->recordFailure();

            return $this->buildErrorEnvelope($correlationId, true, true);
        }

        $encodedBody = json_encode(
            $context,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        $headers = [
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
            'X-Correlation-Id' => $correlationId,
        ];

        $options = [
            'mtls' => $this->mtlsConfig,
            'timeout_ms' => 450,
        ];

        for ($attempt = 0; $attempt <= $this->maxRetries; $attempt++) {
            try {
                $response = ($this->httpClient)(
                    'POST',
                    $this->endpoint,
                    $headers,
                    $encodedBody,
                    $options
                );
            } catch (Throwable) {
                $this->circuitBreaker->recordFailure();
                if ($attempt < $this->maxRetries && $this->circuitBreaker->canAttempt()) {
                    $this->sleepBackoff($attempt);
                    continue;
                }

                return $this->buildErrorEnvelope($correlationId, true, true);
            }

            $statusCode = is_int($response['status'] ?? null) ? $response['status'] : 503;
            $rawBody = $response['body'] ?? '';

            if ($statusCode >= 200 && $statusCode < 300) {
                $decoded = $this->decodeBody($rawBody);
                if ($decoded === null) {
                    $this->circuitBreaker->recordFailure();
                    if ($attempt < $this->maxRetries && $this->circuitBreaker->canAttempt()) {
                        $this->sleepBackoff($attempt);
                        continue;
                    }

                    return $this->buildErrorEnvelope($correlationId, true, true);
                }

                $this->circuitBreaker->recordSuccess();

                return [
                    'ok' => true,
                    'mode' => self::MODE_MTLS_SIDECAR,
                    'status_code' => $statusCode,
                    'data' => $decoded,
                    'correlation_id' => $correlationId,
                    'attempts' => $attempt + 1,
                ];
            }

            if ($statusCode === 429 || $statusCode >= 500) {
                $this->circuitBreaker->recordFailure();
                if ($attempt < $this->maxRetries && $this->circuitBreaker->canAttempt()) {
                    $this->sleepBackoff($attempt);
                    continue;
                }

                return $this->buildErrorEnvelope($correlationId, true, true);
            }

            // 4xx (other than 429): fail immediately without retrying
            $decodedError = $this->decodeBody($rawBody);

            return [
                'ok' => false,
                'mode' => self::MODE_MTLS_SIDECAR,
                'status_code' => $statusCode,
                'retryable' => false,
                'code' => 'SIDECAR_CLIENT_ERROR',
                'error_code' => 'SIDECAR_CLIENT_ERROR',
                'error' => $decodedError ?? ['raw' => $rawBody],
                'correlation_id' => $correlationId,
                'attempts' => $attempt + 1,
            ];
        }

        return $this->buildErrorEnvelope($correlationId, true, true);
    }

    /**
     * @return array<string, mixed>
     */
    public function probeHealth(string $correlationId): array
    {
        if ($this->mode === self::MODE_STANDALONE_L1) {
            return [
                'healthy' => true,
                'mode' => self::MODE_STANDALONE_L1,
                'circuit_state' => $this->circuitBreaker->getState(),
                'correlation_id' => $correlationId,
            ];
        }

        if ($this->mode === self::MODE_DEGRADED) {
            return [
                'healthy' => false,
                'mode' => self::MODE_DEGRADED,
                'circuit_state' => $this->circuitBreaker->getState(),
                'correlation_id' => $correlationId,
                'error' => $this->buildErrorEnvelope($correlationId, true, true),
            ];
        }

        $this->validateEndpoint();
        $this->validateMtlsConfig();

        if ($this->httpClient === null || $this->endpoint === null) {
            $this->circuitBreaker->recordFailure();

            return [
                'healthy' => false,
                'mode' => self::MODE_MTLS_SIDECAR,
                'circuit_state' => $this->circuitBreaker->getState(),
                'correlation_id' => $correlationId,
                'error' => $this->buildErrorEnvelope($correlationId, true, true),
            ];
        }

        $healthUrl = rtrim($this->endpoint, '/') . '/health';
        try {
            $response = ($this->httpClient)(
                'GET',
                $healthUrl,
                [
                    'Accept' => 'application/json',
                    'X-Correlation-Id' => $correlationId,
                ],
                null,
                [
                    'mtls' => $this->mtlsConfig,
                    'timeout_ms' => 300,
                ]
            );
            $statusCode = is_int($response['status'] ?? null) ? $response['status'] : 503;
            if ($statusCode >= 200 && $statusCode < 300) {
                $this->circuitBreaker->recordSuccess();

                return [
                    'healthy' => true,
                    'mode' => self::MODE_MTLS_SIDECAR,
                    'status_code' => $statusCode,
                    'circuit_state' => $this->circuitBreaker->getState(),
                    'correlation_id' => $correlationId,
                ];
            }
        } catch (Throwable) {
            // Fall through to failure recording
        }

        $this->circuitBreaker->recordFailure();

        return [
            'healthy' => false,
            'mode' => self::MODE_MTLS_SIDECAR,
            'circuit_state' => $this->circuitBreaker->getState(),
            'correlation_id' => $correlationId,
            'error' => $this->buildErrorEnvelope($correlationId, true, true),
        ];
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
            'ok' => false,
            'code' => self::ERROR_PROVIDER_UNAVAILABLE,
            'error_code' => self::ERROR_PROVIDER_UNAVAILABLE,
            'message' => 'Payment portal sidecar provider is currently unavailable.',
            'retryable' => $retryable,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'mode' => self::MODE_DEGRADED,
            'circuit_state' => $this->circuitBreaker->getState(),
            'correlation_id' => $correlationId,
        ];
    }

    private function normalizeHost(string $host): string
    {
        $trimmed = strtolower(trim($host));
        if (str_starts_with($trimmed, '[') && str_ends_with($trimmed, ']')) {
            $trimmed = substr($trimmed, 1, -1);
        }

        return rtrim($trimmed, '.');
    }

    private function isDisallowedIp(string $candidate): bool
    {
        $validatedIp = filter_var($candidate, FILTER_VALIDATE_IP);
        if ($validatedIp === false) {
            return false;
        }

        // Reject private, loopback, link-local, and reserved ranges for both IPv4 and IPv6
        $publicIp = filter_var(
            $validatedIp,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        );
        if ($publicIp === false) {
            return true;
        }

        $packed = @inet_pton($validatedIp);
        if ($packed === false) {
            return true;
        }

        // Explicitly block CGNAT 100.64.0.0/10 and IPv4-mapped IPv6 addresses targeting private/reserved IPs
        if (strlen($packed) === 4) {
            $firstOctet = ord($packed[0]);
            $secondOctet = ord($packed[1]);
            if ($firstOctet === 100 && $secondOctet >= 64 && $secondOctet <= 127) {
                return true;
            }
            if ($firstOctet === 169 && $secondOctet === 254) {
                return true;
            }
            if ($firstOctet === 127 || $firstOctet === 0) {
                return true;
            }
        } elseif (strlen($packed) === 16) {
            // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
            if (substr($packed, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
                $mappedIpv4 = inet_ntop(substr($packed, 12, 4));
                if ($mappedIpv4 === false || $this->isDisallowedIp($mappedIpv4)) {
                    return true;
                }
            }

            // Explicit fe80::/10 link-local and fc00::/7 ULA checks
            $firstByte = ord($packed[0]);
            $secondByte = ord($packed[1]);
            if (($firstByte & 0xfe) === 0xfc) {
                return true;
            }
            if ($firstByte === 0xfe && ($secondByte & 0xc0) === 0x80) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function decodeBody(mixed $rawBody): ?array
    {
        if (is_array($rawBody)) {
            return $rawBody;
        }

        if (!is_string($rawBody)) {
            return null;
        }

        if (trim($rawBody) === '') {
            return [];
        }

        try {
            $decoded = json_decode($rawBody, true, 512, JSON_THROW_ON_ERROR);

            return is_array($decoded) ? $decoded : null;
        } catch (JsonException) {
            return null;
        }
    }

    private function sleepBackoff(int $attempt): void
    {
        $delayMs = $this->baseBackoffMs * (1 << $attempt);
        ($this->sleeper)($delayMs);
    }
}
