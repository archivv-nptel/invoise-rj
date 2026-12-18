<?php

declare(strict_types=1);

namespace Core\Accounting;

final class AccountingSyncXeroQuickbooksTallyAdapter
{
    public const DEFAULT_SIDECAR_SERVICE = 'einvoice-svc';

    public const DEFAULT_ENDPOINT_URL = 'https://einvoice-svc.meridian.example/v1/accounting/dispatch';

    private readonly bool $standaloneMode;

    private readonly bool $allowInsecureHttp;

    private readonly string $serviceName;

    private readonly string $endpointUrl;

    private readonly bool $mtlsEnabled;

    private readonly string $certPath;

    private readonly string $keyPath;

    private readonly string $caBundlePath;

    private readonly int $failureThreshold;

    private readonly int $openSeconds;

    private int $consecutiveFailures = 0;

    private ?float $circuitOpenUntil = null;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array $config = [])
    {
        $this->standaloneMode = (bool) ($config['standalone_mode'] ?? true);
        $sidecar = is_array($config['sidecar'] ?? null) ? $config['sidecar'] : [];
        $mtls = is_array($sidecar['mtls'] ?? null) ? $sidecar['mtls'] : [];
        $circuit = is_array($sidecar['circuit_breaker'] ?? null) ? $sidecar['circuit_breaker'] : [];

        $this->serviceName = (string) ($sidecar['service_name'] ?? self::DEFAULT_SIDECAR_SERVICE);
        $this->endpointUrl = (string) ($sidecar['endpoint_url'] ?? self::DEFAULT_ENDPOINT_URL);
        $this->allowInsecureHttp = (bool) ($sidecar['allow_insecure_http'] ?? false);

        $this->mtlsEnabled = (bool) ($mtls['enabled'] ?? true);
        $this->certPath = (string) ($mtls['cert_path'] ?? '/etc/ssl/certs/einvoice-svc-client.pem');
        $this->keyPath = (string) ($mtls['key_path'] ?? '/etc/ssl/private/einvoice-svc-client.key');
        $this->caBundlePath = (string) ($mtls['ca_bundle_path'] ?? '/etc/ssl/certs/einvoice-svc-ca.pem');

        $this->failureThreshold = max(1, (int) ($circuit['failure_threshold'] ?? 3));
        $this->openSeconds = max(1, (int) ($circuit['open_seconds'] ?? 30));
    }

    public function isStandalone(): bool
    {
        return $this->standaloneMode;
    }

    public function sanitizeCorrelationId(?string $correlationId): string
    {
        $raw = (string) $correlationId;
        $cleaned = preg_replace('/[\r\n\0\x00-\x1F\x7F]+/', '', $raw);
        $normalized = trim($cleaned ?? '');
        if ($normalized === '') {
            return 'corr_' . bin2hex(random_bytes(8));
        }

        return substr($normalized, 0, 128);
    }

    public function validateEndpointUrl(string $url): string
    {
        $trimmed = trim($url);
        if ($trimmed === '' || preg_match('/[\r\n\0]/', $trimmed) === 1) {
            throw DomainException::badRequest('SSRF_BLOCKED', 'Endpoint URL is empty or contains control characters.');
        }

        $parsed = parse_url($trimmed);
        if (!is_array($parsed) || !isset($parsed['scheme'], $parsed['host'])) {
            throw DomainException::badRequest('SSRF_BLOCKED', 'Endpoint URL must include a valid scheme and host.');
        }

        $scheme = strtolower($parsed['scheme']);
        if ($scheme === 'file' || $scheme === 'ftp' || $scheme === 'gopher' || $scheme === 'dict' || $scheme === 'ldap') {
            throw DomainException::badRequest(
                'SSRF_BLOCKED',
                sprintf('Endpoint URL scheme "%s" is forbidden.', $scheme),
                ['scheme' => $scheme]
            );
        }

        if ($scheme === 'http' && !$this->allowInsecureHttp) {
            throw DomainException::badRequest(
                'INSECURE_SCHEME_BLOCKED',
                'Plaintext http:// endpoints are blocked by mTLS policy.',
                ['scheme' => $scheme]
            );
        }

        if ($scheme !== 'https' && $scheme !== 'http') {
            throw DomainException::badRequest(
                'SSRF_BLOCKED',
                sprintf('Unsupported endpoint URL scheme "%s".', $scheme),
                ['scheme' => $scheme]
            );
        }

        $host = strtolower(trim($parsed['host'], '[]'));
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.localhost') || str_ends_with($host, '.local') || $host === 'metadata.google.internal' || $host === 'metadata') {
            throw DomainException::badRequest(
                'SSRF_BLOCKED',
                sprintf('Endpoint host "%s" is blocked by SSRF policy.', $host),
                ['host' => $host]
            );
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if ($this->isForbiddenIp($host)) {
                throw DomainException::badRequest(
                    'SSRF_BLOCKED',
                    sprintf('Endpoint IP "%s" is blocked by SSRF policy.', $host),
                    ['host' => $host]
                );
            }
        }

        return $trimmed;
    }

    /**
     * @return array{
     *     service_name: string,
     *     mtls_enabled: bool,
     *     cert_path: string,
     *     key_path: string,
     *     ca_bundle_path: string,
     *     endpoint_url: string
     * }
     */
    public function mtlsConfiguration(): array
    {
        return [
            'service_name' => $this->serviceName,
            'mtls_enabled' => $this->mtlsEnabled,
            'cert_path' => $this->certPath,
            'key_path' => $this->keyPath,
            'ca_bundle_path' => $this->caBundlePath,
            'endpoint_url' => $this->endpointUrl,
        ];
    }

    public function isCircuitOpen(): bool
    {
        if ($this->circuitOpenUntil === null) {
            return false;
        }

        if (microtime(true) >= $this->circuitOpenUntil) {
            $this->circuitOpenUntil = null;
            $this->consecutiveFailures = 0;

            return false;
        }

        return true;
    }

    public function recordFailure(): void
    {
        $this->consecutiveFailures++;
        if ($this->consecutiveFailures >= $this->failureThreshold) {
            $this->circuitOpenUntil = microtime(true) + $this->openSeconds;
        }
    }

    public function recordSuccess(): void
    {
        $this->consecutiveFailures = 0;
        $this->circuitOpenUntil = null;
    }

    public function resetCircuit(): void
    {
        $this->consecutiveFailures = 0;
        $this->circuitOpenUntil = null;
    }

    /**
     * @return array{
     *     open: bool,
     *     consecutive_failures: int,
     *     failure_threshold: int,
     *     open_seconds: int
     * }
     */
    public function circuitState(): array
    {
        return [
            'open' => $this->isCircuitOpen(),
            'consecutive_failures' => $this->consecutiveFailures,
            'failure_threshold' => $this->failureThreshold,
            'open_seconds' => $this->openSeconds,
        ];
    }

    /**
     * Dispatch transformed accounting payload through the mTLS sidecar boundary or standalone engine.
     *
     * @param array<string, mixed> $mappedPayload
     * @param array<string, mixed> $options
     *
     * @return array<string, mixed>
     */
    public function dispatch(
        string $provider,
        array $mappedPayload,
        string $correlationId,
        array $options = []
    ): array {
        $startNs = hrtime(true);
        $safeCorrelationId = $this->sanitizeCorrelationId($correlationId);
        $targetUrl = isset($options['endpoint_url']) && is_string($options['endpoint_url'])
            ? $options['endpoint_url']
            : $this->endpointUrl;

        $validatedUrl = $this->validateEndpointUrl($targetUrl);

        if ($this->isCircuitOpen()) {
            throw DomainException::serviceUnavailable(
                'SIDECAR_CIRCUIT_OPEN',
                'Accounting sidecar circuit breaker is open.',
                ['service' => $this->serviceName]
            );
        }

        if (($options['simulate_sidecar_failure'] ?? false) === true) {
            $this->recordFailure();

            throw DomainException::serviceUnavailable(
                'SIDECAR_UNAVAILABLE',
                'Accounting sidecar failed to respond within SLA.',
                ['service' => $this->serviceName, 'correlation_id' => $safeCorrelationId]
            );
        }

        if (!$this->standaloneMode) {
            $this->recordFailure();

            throw DomainException::serviceUnavailable(
                'SIDECAR_TRANSPORT_UNAVAILABLE',
                'External mTLS sidecar transport is not reachable in this environment.',
                ['service' => $this->serviceName, 'endpoint_url' => $validatedUrl]
            );
        }

        $this->recordSuccess();
        $latencyMs = round((hrtime(true) - $startNs) / 1_000_000, 4);
        $fingerprint = ChecksumChain::fingerprint($mappedPayload);

        return [
            'mode' => 'standalone',
            'sidecar_service' => $this->serviceName,
            'endpoint_url' => $validatedUrl,
            'mtls_enforced' => $this->mtlsEnabled,
            'provider' => $provider,
            'provider_reference' => sprintf('%s_ext_%s', $provider, substr($fingerprint, 0, 12)),
            'correlation_id' => $safeCorrelationId,
            'latency_ms' => $latencyMs,
            'dispatched_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    private function isForbiddenIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                return true;
            }

            if (str_starts_with($ip, '127.') || str_starts_with($ip, '169.254.') || str_starts_with($ip, '0.') || str_starts_with($ip, '100.64.')) {
                return true;
            }

            return false;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                return true;
            }

            $lower = strtolower($ip);
            if ($lower === '::1' || $lower === '::' || str_starts_with($lower, 'fe80:') || str_starts_with($lower, 'fc') || str_starts_with($lower, 'fd') || str_starts_with($lower, '::ffff:')) {
                return true;
            }
        }

        return false;
    }
}
