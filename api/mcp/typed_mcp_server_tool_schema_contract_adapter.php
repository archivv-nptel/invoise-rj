<?php

declare(strict_types=1);

namespace Api\Mcp;

final class TypedMcpServerToolSchemaContractAdapter
{
    public const CIRCUIT_CLOSED = 'CLOSED';
    public const CIRCUIT_OPEN = 'OPEN';
    public const CIRCUIT_HALF_OPEN = 'HALF_OPEN';

    private bool $standaloneMode;

    private ?string $upstreamUrl;

    /** @var list<string> */
    private array $allowedHosts;

    private int $failureThreshold;

    private int $recoverySeconds;

    private int $consecutiveFailures = 0;

    private ?int $openedAtTimestamp = null;

    private ?string $mtlsCertPath;

    private ?string $mtlsKeyPath;

    private ?string $mtlsCaPath;

    /**
     * @param list<string> $allowedHosts
     */
    public function __construct(
        bool $standaloneMode = true,
        ?string $upstreamUrl = null,
        array $allowedHosts = [],
        int $failureThreshold = 3,
        int $recoverySeconds = 30,
        ?string $mtlsCertPath = null,
        ?string $mtlsKeyPath = null,
        ?string $mtlsCaPath = null
    ) {
        $this->standaloneMode = $standaloneMode;
        $this->upstreamUrl = $upstreamUrl !== null && trim($upstreamUrl) !== '' ? trim($upstreamUrl) : null;
        $this->allowedHosts = array_map('strtolower', $allowedHosts);
        $this->failureThreshold = max(1, $failureThreshold);
        $this->recoverySeconds = max(1, $recoverySeconds);
        $this->mtlsCertPath = $mtlsCertPath !== null && trim($mtlsCertPath) !== '' ? trim($mtlsCertPath) : null;
        $this->mtlsKeyPath = $mtlsKeyPath !== null && trim($mtlsKeyPath) !== '' ? trim($mtlsKeyPath) : null;
        $this->mtlsCaPath = $mtlsCaPath !== null && trim($mtlsCaPath) !== '' ? trim($mtlsCaPath) : null;
    }

    public function assertNoCrlf(string $value, string $fieldName = 'input'): void
    {
        if (str_contains($value, "\r") || str_contains($value, "\n")) {
            throw DomainException::badRequest(
                'CRLF_INJECTION_DETECTED',
                sprintf('Header or URL field "%s" contains forbidden CR/LF characters.', $fieldName)
            );
        }
    }

    public function assertSafeUrl(string $url): void
    {
        $this->assertNoCrlf($url, 'upstream_url');

        $parts = parse_url($url);
        if (!is_array($parts)) {
            throw DomainException::badRequest('INVALID_UPSTREAM_URL', 'Upstream MCP URL could not be parsed.');
        }

        $scheme = strtolower(is_string($parts['scheme'] ?? null) ? $parts['scheme'] : '');
        if ($scheme !== 'https') {
            throw DomainException::forbidden(
                'SSRF_INSECURE_SCHEME',
                'Upstream MCP endpoint must use HTTPS with mTLS.'
            );
        }

        $host = strtolower(is_string($parts['host'] ?? null) ? $parts['host'] : '');
        if ($host === '') {
            throw DomainException::badRequest('INVALID_UPSTREAM_HOST', 'Upstream MCP URL is missing a host.');
        }

        $blockedHosts = ['localhost', '127.0.0.1', '::1', '0.0.0.0', '169.254.169.254', 'metadata.google.internal'];
        if (in_array($host, $blockedHosts, true) || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            throw DomainException::forbidden(
                'SSRF_BLOCKED_HOST',
                sprintf('Upstream host "%s" is blocked by SSRF policy.', $host)
            );
        }

        $cleanHost = trim($host, '[]');
        if (filter_var($cleanHost, FILTER_VALIDATE_IP) !== false) {
            if (filter_var($cleanHost, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                throw DomainException::forbidden(
                    'SSRF_PRIVATE_IP_BLOCKED',
                    sprintf('Upstream IP "%s" falls in a private or reserved range.', $cleanHost)
                );
            }
        }

        if ($this->allowedHosts !== [] && !in_array($host, $this->allowedHosts, true)) {
            throw DomainException::forbidden(
                'SSRF_HOST_NOT_ALLOWLISTED',
                sprintf('Upstream host "%s" is not in the configured mTLS allowlist.', $host)
            );
        }
    }

    public function assertMtlsConfigured(): void
    {
        if ($this->standaloneMode) {
            return;
        }

        if ($this->mtlsCertPath === null || $this->mtlsKeyPath === null || $this->mtlsCaPath === null) {
            throw DomainException::unavailable(
                'MTLS_NOT_CONFIGURED',
                'mTLS client certificate, private key, and CA bundle are required for non-standalone upstream calls.'
            );
        }

        $this->assertNoCrlf($this->mtlsCertPath, 'mtls_cert_path');
        $this->assertNoCrlf($this->mtlsKeyPath, 'mtls_key_path');
        $this->assertNoCrlf($this->mtlsCaPath, 'mtls_ca_path');
    }

    public function circuitState(?int $nowTimestamp = null): string
    {
        if ($this->openedAtTimestamp === null) {
            return self::CIRCUIT_CLOSED;
        }

        $now = $nowTimestamp ?? time();
        if (($now - $this->openedAtTimestamp) >= $this->recoverySeconds) {
            return self::CIRCUIT_HALF_OPEN;
        }

        return self::CIRCUIT_OPEN;
    }

    public function isCircuitOpen(?int $nowTimestamp = null): bool
    {
        return $this->circuitState($nowTimestamp) === self::CIRCUIT_OPEN;
    }

    public function recordSuccess(): void
    {
        $this->consecutiveFailures = 0;
        $this->openedAtTimestamp = null;
    }

    public function recordFailure(?int $nowTimestamp = null): void
    {
        $this->consecutiveFailures++;
        if ($this->consecutiveFailures >= $this->failureThreshold) {
            $this->openedAtTimestamp = $nowTimestamp ?? time();
        }
    }

    public function resetCircuit(): void
    {
        $this->consecutiveFailures = 0;
        $this->openedAtTimestamp = null;
    }

    /**
     * @param array<string, mixed> $arguments
     * @return array<string, mixed>
     */
    public function executeTool(
        string $toolName,
        array $arguments,
        string $tenantId,
        bool $forceDegraded = false,
        ?int $nowTimestamp = null
    ): array {
        $this->assertNoCrlf($toolName, 'tool_name');
        $this->assertNoCrlf($tenantId, 'tenant_id');

        if ($forceDegraded || $this->isCircuitOpen($nowTimestamp)) {
            $this->recordFailure($nowTimestamp);

            throw DomainException::unavailable(
                'UPSTREAM_MCP_DEGRADED',
                'Upstream MCP runtime is degraded or circuit breaker is open.',
                ['circuit_state' => $this->circuitState($nowTimestamp)]
            );
        }

        if (!$this->standaloneMode) {
            if ($this->upstreamUrl === null) {
                $this->recordFailure($nowTimestamp);
                throw DomainException::unavailable('UPSTREAM_URL_MISSING', 'Upstream MCP URL is not configured.');
            }
            $this->assertSafeUrl($this->upstreamUrl);
            $this->assertMtlsConfigured();
        }

        $result = $this->executeStandaloneDeterministic($toolName, $arguments, $tenantId);
        $this->recordSuccess();

        return $result;
    }

    /**
     * @return array<string, mixed>
     */
    public function status(): array
    {
        return [
            'mode' => $this->standaloneMode ? 'standalone' : 'mtls_upstream',
            'circuit_state' => $this->circuitState(),
            'consecutive_failures' => $this->consecutiveFailures,
            'failure_threshold' => $this->failureThreshold,
            'mtls_configured' => $this->mtlsCertPath !== null && $this->mtlsKeyPath !== null && $this->mtlsCaPath !== null,
        ];
    }

    /**
     * @param array<string, mixed> $arguments
     * @return array<string, mixed>
     */
    private function executeStandaloneDeterministic(string $toolName, array $arguments, string $tenantId): array
    {
        $digest = substr(hash('sha256', $tenantId . '|' . $toolName . '|' . ChecksumChain::canonicalize($arguments)), 0, 16);

        return [
            'adapter_mode' => $this->standaloneMode ? 'standalone' : 'mtls_upstream',
            'tool_name' => $toolName,
            'tenant_id' => $tenantId,
            'execution_ref' => 'exec_' . $digest,
            'executed_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'output' => [
                'ok' => true,
                'deterministic_digest' => $digest,
                'echo_arguments' => $arguments,
            ],
        ];
    }
}
