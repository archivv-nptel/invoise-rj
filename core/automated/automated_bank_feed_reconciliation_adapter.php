<?php

declare(strict_types=1);

namespace Core\Automated;


final class AutomatedBankFeedReconciliationAdapter
{
    /** @var array<string, mixed> */
    private const DEFAULT_CONFIG = [
        'sidecar_endpoint' => 'https://einvoice-svc.meridian.internal/api/v2',
        'standalone_mode' => true,
        'allow_insecure_local' => false,
        'mtls_enabled' => false,
        'mtls_cert_path' => '',
        'mtls_key_path' => '',
        'mtls_ca_path' => '',
        'timeout_ms' => 1500,
        'delay_sleep_enabled' => false,
    ];

    /** @var array<string, mixed> */
    private array $config;

    private TargetCircuitBreakerRegistry $circuitBreakers;

    private ExponentialJitterBackoff $backoff;

    /** @var (callable(string, array<string, mixed>, array<string, string>): array<string, mixed>)|null */
    private $transport;

    /**
     * @param array<string, mixed> $config
     * @param (callable(string, array<string, mixed>, array<string, string>): array<string, mixed>)|null $transport
     */
    public function __construct(
        array $config = [],
        ?TargetCircuitBreakerRegistry $circuitBreakers = null,
        ?ExponentialJitterBackoff $backoff = null,
        ?callable $transport = null
    ) {
        $this->config = array_merge(self::DEFAULT_CONFIG, $config);
        $this->circuitBreakers = $circuitBreakers ?? new TargetCircuitBreakerRegistry();
        $this->backoff = $backoff ?? new ExponentialJitterBackoff();
        $this->transport = $transport;
    }

    public function validateEndpointUrl(string $url): void
    {
        if ($url === '' || str_contains($url, "\r") || str_contains($url, "\n") || str_contains($url, "\0")) {
            throw DomainException::validation('Endpoint URL must be a non-empty string without control characters.');
        }

        if (stripos($url, 'file://') === 0) {
            throw DomainException::validation('Endpoint URL must not use the file:// scheme.');
        }

        $parsed = parse_url($url);
        if (!is_array($parsed) || !array_key_exists('scheme', $parsed) || !array_key_exists('host', $parsed)) {
            throw DomainException::validation('Endpoint URL is malformed.');
        }

        $scheme = strtolower((string) $parsed['scheme']);
        $allowInsecureLocal = (bool) $this->config['allow_insecure_local'];

        if ($scheme === 'http') {
            if (!$allowInsecureLocal) {
                throw DomainException::validation('Insecure http:// endpoint URLs are blocked unless allow_insecure_local is enabled.');
            }
        } elseif ($scheme !== 'https') {
            throw DomainException::validation(sprintf('Unsupported endpoint URL scheme "%s".', $scheme));
        }

        $host = strtolower(trim((string) $parsed['host'], '[]'));
        if ($host === '') {
            throw DomainException::validation('Endpoint URL host must not be empty.');
        }

        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || $host === 'metadata.google.internal'
            || $host === 'metadata.goog'
        ) {
            throw DomainException::validation(sprintf('Endpoint URL host "%s" is blocked.', $host));
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if ($this->isBlockedIpv4($host)) {
                throw DomainException::validation(sprintf('Endpoint URL IPv4 address "%s" is blocked.', $host));
            }
            return;
        }

        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            if ($this->isBlockedIpv6($host)) {
                throw DomainException::validation(sprintf('Endpoint URL IPv6 address "%s" is blocked.', $host));
            }
        }
    }

    public function sanitizeCorrelationId(string $correlationId): string
    {
        if (str_contains($correlationId, "\r") || str_contains($correlationId, "\n")) {
            throw DomainException::validation('Correlation ID must not contain CR or LF characters.');
        }

        if (strlen($correlationId) > 128) {
            throw DomainException::validation('Correlation ID must not exceed 128 characters.');
        }

        return trim($correlationId);
    }

    public function validateMtlsConfig(): void
    {
        if (!(bool) $this->config['mtls_enabled']) {
            return;
        }

        $certPath = is_string($this->config['mtls_cert_path']) ? trim($this->config['mtls_cert_path']) : '';
        $keyPath = is_string($this->config['mtls_key_path']) ? trim($this->config['mtls_key_path']) : '';
        $caPath = is_string($this->config['mtls_ca_path']) ? trim($this->config['mtls_ca_path']) : '';

        if ($certPath === '' || !is_file($certPath) || !is_readable($certPath)) {
            throw DomainException::validation('mTLS client certificate path does not exist or is not readable.');
        }

        if ($keyPath === '' || !is_file($keyPath) || !is_readable($keyPath)) {
            throw DomainException::validation('mTLS client key path does not exist or is not readable.');
        }

        if ($caPath !== '' && (!is_file($caPath) || !is_readable($caPath))) {
            throw DomainException::validation('mTLS CA bundle path does not exist or is not readable.');
        }
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function dispatchReconciliation(
        string $tenantId,
        string $target,
        array $payload,
        string $correlationId = ''
    ): array {
        $corr = $this->sanitizeCorrelationId($correlationId);
        $cleanTarget = trim($target);
        if ($cleanTarget === '') {
            throw DomainException::validation('Target provider must be a non-empty string.');
        }

        if (!$this->circuitBreakers->allowRequest($cleanTarget)) {
            throw DomainException::providerUnavailable('OWN20_PROVIDER_UNAVAILABLE');
        }

        if ((bool) $this->config['standalone_mode'] && $this->transport === null) {
            $this->circuitBreakers->recordSuccess($cleanTarget);
            return [
                'provider' => $cleanTarget,
                'mode' => 'standalone',
                'accepted' => true,
                'correlation_id' => $corr,
            ];
        }

        $endpoint = is_string($this->config['sidecar_endpoint']) ? $this->config['sidecar_endpoint'] : '';
        $this->validateEndpointUrl($endpoint);
        $this->validateMtlsConfig();

        $url = rtrim($endpoint, '/') . '/reconciliations/' . rawurlencode($cleanTarget);
        $headers = [
            'Content-Type' => 'application/json',
            'X-Tenant-Id' => $tenantId,
            'X-Target-Provider' => $cleanTarget,
            'X-Correlation-Id' => $corr,
            'X-Timeout-Ms' => (string) ((int) $this->config['timeout_ms']),
        ];

        $maxAttempts = max(1, $this->backoff->maxAttempts());
        $sleepEnabled = (bool) $this->config['delay_sleep_enabled'];
        $transport = $this->transport;

        for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
            try {
                if ($transport === null) {
                    throw new \RuntimeException('No reconciliation transport configured.');
                }

                $response = $transport($url, $payload, $headers);
                $this->circuitBreakers->recordSuccess($cleanTarget);

                return array_merge(
                    [
                        'provider' => $cleanTarget,
                        'mode' => 'remote',
                        'accepted' => true,
                        'correlation_id' => $corr,
                        'attempts' => $attempt,
                    ],
                    $response
                );
            } catch (\Throwable) {
                if ($attempt < $maxAttempts && $sleepEnabled) {
                    $delayMs = $this->backoff->computeDelayMs($attempt);
                    if ($delayMs > 0) {
                        usleep($delayMs * 1000);
                    }
                }
            }
        }

        $this->circuitBreakers->recordFailure($cleanTarget);
        throw DomainException::providerUnavailable('OWN20_PROVIDER_UNAVAILABLE');
    }

    /**
     * @return array{
     *     status: string,
     *     targets: array<string, mixed>,
     *     mtls_enabled: bool,
     *     standalone_mode: bool,
     *     sidecar_endpoint: string
     * }
     */
    public function probeHealth(): array
    {
        $endpoint = is_string($this->config['sidecar_endpoint']) ? $this->config['sidecar_endpoint'] : '';
        $this->validateEndpointUrl($endpoint);
        $this->validateMtlsConfig();

        $targets = $this->circuitBreakers->snapshot();
        $status = 'healthy';
        foreach ($targets as $targetState) {
            if ($targetState['state'] === 'open') {
                $status = 'degraded';
                break;
            }
        }

        return [
            'status' => $status,
            'targets' => $targets,
            'mtls_enabled' => (bool) $this->config['mtls_enabled'],
            'standalone_mode' => (bool) $this->config['standalone_mode'],
            'sidecar_endpoint' => $endpoint,
        ];
    }

    public function circuitBreakers(): TargetCircuitBreakerRegistry
    {
        return $this->circuitBreakers;
    }

    private function isBlockedIpv4(string $ip): bool
    {
        $long = ip2long($ip);
        if ($long === false) {
            return true;
        }

        $cidrs = [
            ['127.0.0.0', 8],
            ['10.0.0.0', 8],
            ['172.16.0.0', 12],
            ['192.168.0.0', 16],
            ['169.254.0.0', 16],
            ['0.0.0.0', 8],
        ];

        foreach ($cidrs as [$network, $prefix]) {
            $networkLong = ip2long($network);
            if ($networkLong === false) {
                continue;
            }
            $mask = -1 << (32 - $prefix);
            if (($long & $mask) === ($networkLong & $mask)) {
                return true;
            }
        }

        return false;
    }

    private function isBlockedIpv6(string $ip): bool
    {
        $packed = inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) {
            return true;
        }

        // ::1 loopback or :: unspecified
        $loopback = inet_pton('::1');
        $unspecified = inet_pton('::');
        if ($packed === $loopback || $packed === $unspecified) {
            return true;
        }

        $firstByte = ord($packed[0]);
        $secondByte = ord($packed[1]);

        // fc00::/7 (unique local addresses)
        if (($firstByte & 0xFE) === 0xFC) {
            return true;
        }

        // fe80::/10 (link-local addresses)
        if ($firstByte === 0xFE && ($secondByte & 0xC0) === 0x80) {
            return true;
        }

        // ::ffff:0:0/96 IPv4-mapped IPv6
        if (str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xFF\xFF")) {
            $mappedIpv4 = inet_ntop(substr($packed, 12, 4));
            if (is_string($mappedIpv4) && $this->isBlockedIpv4($mappedIpv4)) {
                return true;
            }
        }

        return false;
    }
}
