<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class R22AuthzedRebacTenantIsolationAdapter
{
    private string $endpointUrl;

    private bool $standaloneMode;

    private bool $mtlsEnabled;

    private string $clientCertPath;

    private string $clientKeyPath;

    private string $caBundlePath;

    private SlidingWindowCircuitBreaker $circuitBreaker;

    /** @var (callable(string, array<string, mixed>, array<string, string>): array<string, mixed>)|null */
    private $transport;

    /**
     * @param array<string, mixed> $config
     * @param (callable(string, array<string, mixed>, array<string, string>): array<string, mixed>)|null $transport
     */
    public function __construct(
        SlidingWindowCircuitBreaker $circuitBreaker,
        array $config = [],
        ?callable $transport = null,
    ) {
        $this->circuitBreaker = $circuitBreaker;
        $this->standaloneMode = !isset($config['standalone_mode']) || (bool) $config['standalone_mode'];
        $rawEndpoint = isset($config['endpoint_url']) && is_string($config['endpoint_url'])
            ? $config['endpoint_url']
            : 'https://authzed.meridian.internal.example/v1/permissions/check';

        $this->endpointUrl = $this->standaloneMode
            ? $rawEndpoint
            : $this->validateEndpointUrl($rawEndpoint);

        $mtls = isset($config['mtls']) && is_array($config['mtls']) ? $config['mtls'] : [];
        $this->mtlsEnabled = isset($mtls['enabled']) && (bool) $mtls['enabled'];
        $this->clientCertPath = isset($mtls['client_cert_path']) && is_string($mtls['client_cert_path']) ? trim($mtls['client_cert_path']) : '';
        $this->clientKeyPath = isset($mtls['client_key_path']) && is_string($mtls['client_key_path']) ? trim($mtls['client_key_path']) : '';
        $this->caBundlePath = isset($mtls['ca_bundle_path']) && is_string($mtls['ca_bundle_path']) ? trim($mtls['ca_bundle_path']) : '';
        $this->transport = $transport;

        if ($this->mtlsEnabled && !$this->standaloneMode) {
            $this->assertMtlsConfigured();
        }
    }

    /**
     * Validate upstream endpoint URL against SSRF, private IP ranges, and CRLF injection.
     */
    public function validateEndpointUrl(string $url): string
    {
        $trimmed = trim($url);
        if ($trimmed === '' || preg_match('/[\r\n\0]/', $trimmed) === 1) {
            throw DomainException::securityViolation('Endpoint URL contains illegal control characters.');
        }

        $parts = parse_url($trimmed);
        if (!is_array($parts)) {
            throw DomainException::securityViolation('Malformed upstream endpoint URL.');
        }

        $scheme = isset($parts['scheme']) ? strtolower($parts['scheme']) : '';
        if ($scheme !== 'https') {
            throw DomainException::securityViolation('Upstream Authzed endpoint must use HTTPS.');
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw DomainException::securityViolation('Credentials embedded in endpoint URL are forbidden.');
        }

        $host = isset($parts['host']) ? strtolower($parts['host']) : '';
        if ($host === '') {
            throw DomainException::securityViolation('Endpoint URL must contain a valid hostname.');
        }

        $blockedHosts = [
            'localhost',
            'localhost.localdomain',
            'metadata.google.internal',
            '169.254.169.254',
            '0.0.0.0',
            '::1',
        ];

        if (
            in_array($host, $blockedHosts, true)
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.internal')
        ) {
            throw DomainException::securityViolation(
                'SSRF protection blocked private or metadata endpoint host.',
                ['host' => $host],
            );
        }

        $cleanHost = trim($host, '[]');
        if (filter_var($cleanHost, FILTER_VALIDATE_IP) !== false) {
            $isPublicIp = filter_var(
                $cleanHost,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
            );
            if ($isPublicIp === false) {
                throw DomainException::securityViolation(
                    'SSRF protection blocked private or reserved IP address.',
                    ['host' => $cleanHost],
                );
            }
        }

        return $trimmed;
    }

    /**
     * Reject CRLF and null-byte header injection attempts.
     */
    public function assertSafeHeaderValue(string $name, string $value): void
    {
        if (preg_match('/^[a-zA-Z0-9-]+$/', $name) !== 1) {
            throw DomainException::securityViolation(
                'Invalid HTTP header name.',
                ['header' => $name],
            );
        }

        if (preg_match('/[\r\n\0]/', $value) === 1) {
            throw DomainException::securityViolation(
                'CRLF header injection detected.',
                ['header' => $name],
            );
        }
    }

    public function circuitBreaker(): SlidingWindowCircuitBreaker
    {
        return $this->circuitBreaker;
    }

    public function isStandaloneMode(): bool
    {
        return $this->standaloneMode;
    }

    /**
     * @return array<string, mixed>
     */
    public function mtlsConfig(): array
    {
        return [
            'enabled' => $this->mtlsEnabled,
            'client_cert_configured' => $this->clientCertPath !== '',
            'client_key_configured' => $this->clientKeyPath !== '',
            'ca_bundle_configured' => $this->caBundlePath !== '',
        ];
    }

    /**
     * Execute a permission check against Authzed (or standalone deterministic backend)
     * guarded by CRLF validation and the sliding-window circuit breaker.
     *
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     * @return array<string, mixed>
     */
    public function checkRemote(string $tenantId, array $payload, array $headers = []): array
    {
        foreach ($headers as $name => $value) {
            $this->assertSafeHeaderValue($name, $value);
        }

        if (!$this->circuitBreaker->allowRequest()) {
            throw DomainException::upstreamUnavailable(
                'Authzed circuit breaker is OPEN.',
                ['circuit_breaker' => $this->circuitBreaker->metrics()],
            );
        }

        if (isset($payload['simulate_upstream_failure']) && $payload['simulate_upstream_failure'] === true) {
            $this->circuitBreaker->recordFailure();

            throw DomainException::upstreamUnavailable(
                'Simulated Authzed upstream failure triggered degraded fallback.',
                ['circuit_breaker' => $this->circuitBreaker->metrics()],
            );
        }

        if ($this->transport !== null) {
            try {
                $response = ($this->transport)($this->endpointUrl, $payload, $headers);
                $this->circuitBreaker->recordSuccess();

                return $response;
            } catch (DomainException $exception) {
                $this->circuitBreaker->recordFailure();
                throw $exception;
            } catch (\Throwable $throwable) {
                $this->circuitBreaker->recordFailure();

                throw DomainException::upstreamUnavailable(
                    'Authzed upstream transport error: ' . $throwable->getMessage(),
                    ['circuit_breaker' => $this->circuitBreaker->metrics()],
                );
            }
        }

        $this->circuitBreaker->recordSuccess();

        return [
            'backend' => $this->standaloneMode ? 'standalone' : 'authzed_mtls',
            'tenant_id' => $tenantId,
            'endpoint' => $this->endpointUrl,
            'mtls_enabled' => $this->mtlsEnabled,
            'checked_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    private function assertMtlsConfigured(): void
    {
        foreach ([$this->clientCertPath, $this->clientKeyPath, $this->caBundlePath] as $path) {
            if ($path === '' || str_contains($path, '..') || preg_match('/[\r\n\0]/', $path) === 1) {
                throw DomainException::securityViolation('Invalid mTLS certificate path configuration.');
            }
        }
    }
}
