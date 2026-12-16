<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class QuoteToR33SignatureToInvoiceAdapter
{
    /** @var array<string, mixed> */
    private array $config;

    private CircuitBreaker $circuitBreaker;

    /** @var (callable(string, array<string, mixed>, array<string, string>): array<string, mixed>)|null */
    private $transport;

    /**
     * @param array<string, mixed> $config
     * @param (callable(string, array<string, mixed>, array<string, string>): array<string, mixed>)|null $transport
     */
    public function __construct(
        array $config = [],
        ?CircuitBreaker $circuitBreaker = null,
        ?callable $transport = null,
    ) {
        $this->config = array_merge(
            [
                'sidecar_endpoint' => 'https://einvoice-svc.meridian.internal/api/v2',
                'allow_insecure_local' => false,
                'standalone_mode' => false,
                'mtls_enabled' => false,
                'mtls_cert_path' => '',
                'mtls_key_path' => '',
                'mtls_ca_path' => '',
                'timeout_ms' => 3000,
            ],
            $config
        );
        $this->circuitBreaker = $circuitBreaker ?? new CircuitBreaker();
        $this->transport = $transport;
    }

    /**
     * Validate outbound sidecar URL against SSRF, protocol downgrade, and metadata endpoint attacks.
     */
    public function validateEndpointUrl(string $url): void
    {
        if ($url === '' || preg_match('/[\r\n\x00]/', $url) === 1) {
            throw DomainException::validation('Invalid sidecar endpoint URL.', ['url' => $url]);
        }

        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
            throw DomainException::validation('Sidecar endpoint URL must include scheme and host.', ['url' => $url]);
        }

        $scheme = strtolower((string) $parts['scheme']);
        $allowInsecureLocal = (bool) ($this->config['allow_insecure_local'] ?? false);

        if ($scheme !== 'https' && !($scheme === 'http' && $allowInsecureLocal)) {
            throw DomainException::validation(
                'Sidecar endpoint URL must use https://.',
                ['scheme' => $scheme, 'allow_insecure_local' => $allowInsecureLocal]
            );
        }

        $host = strtolower(trim((string) $parts['host'], '[]'));
        if ($host === '') {
            throw DomainException::validation('Sidecar endpoint host cannot be empty.', ['url' => $url]);
        }

        if ($allowInsecureLocal) {
            return;
        }

        $blockedHosts = [
            'localhost',
            'localhost.localdomain',
            'ip6-localhost',
            'ip6-loopback',
            'metadata.google.internal',
            'metadata',
        ];
        if (
            in_array($host, $blockedHosts, true)
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.localdomain')
        ) {
            throw DomainException::validation(
                sprintf('Blocked sidecar endpoint host "%s".', $host),
                ['host' => $host]
            );
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false && $this->isPrivateOrMetadataIp($host)) {
            throw DomainException::validation(
                sprintf('Blocked private, loopback, or metadata IP address "%s".', $host),
                ['host' => $host]
            );
        }
    }

    /**
     * Sanitize correlation ID to prevent CRLF header injection.
     */
    public function sanitizeCorrelationId(string $correlationId): string
    {
        if (preg_match('/[\r\n]/', $correlationId) === 1) {
            throw DomainException::validation(
                'Correlation ID contains prohibited CR/LF characters.',
                ['field' => 'correlation_id']
            );
        }

        $cleaned = preg_replace('/[\x00-\x1F\x7F]/', '', trim($correlationId));
        $sanitized = is_string($cleaned) ? $cleaned : '';

        if (strlen($sanitized) > 128) {
            throw DomainException::validation(
                'Correlation ID exceeds maximum length of 128 characters.',
                ['field' => 'correlation_id']
            );
        }

        return $sanitized;
    }

    /**
     * Validate mTLS certificate and key paths when mTLS is enabled.
     */
    public function validateMtlsConfig(): void
    {
        if (!(bool) ($this->config['mtls_enabled'] ?? false)) {
            return;
        }

        $certPath = (string) ($this->config['mtls_cert_path'] ?? '');
        $keyPath = (string) ($this->config['mtls_key_path'] ?? '');
        $caPath = (string) ($this->config['mtls_ca_path'] ?? '');

        foreach (['mtls_cert_path' => $certPath, 'mtls_key_path' => $keyPath] as $field => $path) {
            if (
                $path === ''
                || str_contains($path, "\0")
                || str_contains($path, '..')
                || !is_file($path)
                || !is_readable($path)
            ) {
                throw DomainException::validation(
                    sprintf('mTLS enabled but %s is missing or unreadable.', $field),
                    ['field' => $field]
                );
            }
        }

        if ($caPath !== '' && (str_contains($caPath, "\0") || str_contains($caPath, '..') || !is_file($caPath) || !is_readable($caPath))) {
            throw DomainException::validation(
                'mTLS enabled but mtls_ca_path is invalid or unreadable.',
                ['field' => 'mtls_ca_path']
            );
        }
    }

    /**
     * Fetch federated ranked results from sidecar einvoice-svc or deterministic standalone provider.
     *
     * @param array<string, mixed> $plan
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function fetchFederatedSources(
        string $tenantId,
        array $plan,
        array $payload,
        string $correlationId = '',
    ): array {
        $safeCorrelationId = $this->sanitizeCorrelationId($correlationId);

        if (!$this->circuitBreaker->allowRequest()) {
            throw DomainException::providerUnavailable(
                'Sidecar einvoice-svc unavailable',
                [
                    'circuit_state' => $this->circuitBreaker->state(),
                    'failure_count' => $this->circuitBreaker->failureCount(),
                ]
            );
        }

        if ($this->transport !== null) {
            $endpoint = (string) ($this->config['sidecar_endpoint'] ?? '');
            if ($endpoint !== '') {
                $this->validateEndpointUrl($endpoint);
            }
            $this->validateMtlsConfig();

            try {
                $response = ($this->transport)(
                    'fetch_federated_sources',
                    [
                        'endpoint' => $endpoint,
                        'tenant_id' => $tenantId,
                        'plan' => $plan,
                        'payload' => $payload,
                    ],
                    [
                        'X-Tenant-Id' => $tenantId,
                        'X-Correlation-Id' => $safeCorrelationId,
                    ]
                );
                $this->circuitBreaker->recordSuccess();

                return $response;
            } catch (\Throwable $e) {
                $this->circuitBreaker->recordFailure();
                throw DomainException::providerUnavailable(
                    'Sidecar einvoice-svc unavailable',
                    [
                        'circuit_state' => $this->circuitBreaker->state(),
                        'failure_count' => $this->circuitBreaker->failureCount(),
                        'reason' => $e->getMessage(),
                    ]
                );
            }
        }

        if ((bool) ($this->config['standalone_mode'] ?? false)) {
            $this->circuitBreaker->recordSuccess();

            return $this->buildDeterministicFederatedResponse($tenantId, $payload);
        }

        $endpoint = (string) ($this->config['sidecar_endpoint'] ?? '');
        $this->validateEndpointUrl($endpoint);
        $this->validateMtlsConfig();

        $this->circuitBreaker->recordFailure();
        throw DomainException::providerUnavailable(
            'Sidecar einvoice-svc unavailable',
            [
                'circuit_state' => $this->circuitBreaker->state(),
                'failure_count' => $this->circuitBreaker->failureCount(),
                'reason' => 'No live HTTP transport configured for sidecar endpoint.',
            ]
        );
    }

    /**
     * Verify R33 signature status via sidecar or deterministic standalone provider.
     *
     * @return array<string, mixed>
     */
    public function verifyR33Signature(
        string $tenantId,
        string $quoteId,
        ?string $envelopeId,
        string $correlationId = '',
    ): array {
        $safeCorrelationId = $this->sanitizeCorrelationId($correlationId);

        if (!$this->circuitBreaker->allowRequest()) {
            throw DomainException::providerUnavailable(
                'Sidecar einvoice-svc unavailable',
                [
                    'circuit_state' => $this->circuitBreaker->state(),
                    'failure_count' => $this->circuitBreaker->failureCount(),
                ]
            );
        }

        if ($this->transport !== null) {
            $endpoint = (string) ($this->config['sidecar_endpoint'] ?? '');
            if ($endpoint !== '') {
                $this->validateEndpointUrl($endpoint);
            }
            $this->validateMtlsConfig();

            try {
                $response = ($this->transport)(
                    'verify_r33_signature',
                    [
                        'endpoint' => $endpoint,
                        'tenant_id' => $tenantId,
                        'quote_id' => $quoteId,
                        'r33_envelope_id' => $envelopeId,
                    ],
                    [
                        'X-Tenant-Id' => $tenantId,
                        'X-Correlation-Id' => $safeCorrelationId,
                    ]
                );
                $this->circuitBreaker->recordSuccess();

                return $response;
            } catch (\Throwable $e) {
                $this->circuitBreaker->recordFailure();
                throw DomainException::providerUnavailable(
                    'Sidecar einvoice-svc unavailable',
                    [
                        'circuit_state' => $this->circuitBreaker->state(),
                        'failure_count' => $this->circuitBreaker->failureCount(),
                        'reason' => $e->getMessage(),
                    ]
                );
            }
        }

        if ((bool) ($this->config['standalone_mode'] ?? false)) {
            $this->circuitBreaker->recordSuccess();
            $hasEnvelope = $envelopeId !== null && trim($envelopeId) !== '';

            return [
                'verified' => $hasEnvelope,
                'envelope_id' => $envelopeId,
                'status' => $hasEnvelope ? 'R33_SIGNED' : 'PENDING_R33_SIGNATURE',
                'signature_hash' => hash('sha256', sprintf('%s|%s|%s', $tenantId, $quoteId, $envelopeId ?? 'pending')),
                'verified_at' => gmdate('Y-m-d\TH:i:s\Z'),
                'provider' => 'standalone_deterministic',
            ];
        }

        $endpoint = (string) ($this->config['sidecar_endpoint'] ?? '');
        $this->validateEndpointUrl($endpoint);
        $this->validateMtlsConfig();

        $this->circuitBreaker->recordFailure();
        throw DomainException::providerUnavailable(
            'Sidecar einvoice-svc unavailable',
            [
                'circuit_state' => $this->circuitBreaker->state(),
                'failure_count' => $this->circuitBreaker->failureCount(),
                'reason' => 'No live HTTP transport configured for R33 signature verification.',
            ]
        );
    }

    /**
     * Fail-fast configuration validation and adapter health probe.
     *
     * @return array<string, mixed>
     */
    public function probeHealth(): array
    {
        $endpoint = (string) ($this->config['sidecar_endpoint'] ?? '');
        if ($endpoint !== '') {
            $this->validateEndpointUrl($endpoint);
        }
        $this->validateMtlsConfig();

        $circuitState = $this->circuitBreaker->state();
        $isHealthy = strtolower($circuitState) === 'closed';

        return [
            'status' => $isHealthy ? 'ok' : 'degraded',
            'circuit_state' => $circuitState,
            'failure_count' => $this->circuitBreaker->failureCount(),
            'mtls_enabled' => (bool) ($this->config['mtls_enabled'] ?? false),
            'sidecar_endpoint' => $endpoint,
            'standalone_mode' => (bool) ($this->config['standalone_mode'] ?? false),
        ];
    }

    public function circuitBreaker(): CircuitBreaker
    {
        return $this->circuitBreaker;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function buildDeterministicFederatedResponse(string $tenantId, array $payload): array
    {
        $sources = is_array($payload['sources'] ?? null) && $payload['sources'] !== []
            ? $payload['sources']
            : QuoteToR33SignatureToInvoiceSchema::DEFAULT_SOURCES;

        $allowedIds = is_array($payload['allowed_doc_ids'] ?? null)
            ? $payload['allowed_doc_ids']
            : (is_array($payload['r22_allowed_ids'] ?? null) ? $payload['r22_allowed_ids'] : []);

        $seedDocIds = $allowedIds !== [] ? array_slice($allowedIds, 0, 10) : [101, 102, 103, 104, 105];
        $quoteId = (string) ($payload['quote_id'] ?? 'Q-FEDERATED');

        /** @var array<string, list<array<string, mixed>>> $rankedLists */
        $rankedLists = [];
        foreach ($sources as $sourceIdx => $sourceName) {
            $sourceKey = (string) $sourceName;
            $list = [];
            foreach ($seedDocIds as $rankIdx => $docId) {
                $intDocId = (int) $docId;
                $list[] = [
                    'id' => (string) $intDocId,
                    'doc_id' => $intDocId,
                    'source' => $sourceKey,
                    'tenant_id' => $tenantId,
                    'quote_id' => $quoteId,
                    'score' => round(1.0 / (1 + $rankIdx + ($sourceIdx * 0.25)), 6),
                    'title' => sprintf('%s:%s:#%d', $sourceKey, $quoteId, $intDocId),
                ];
            }
            $rankedLists[$sourceKey] = $list;
        }

        return [
            'provider' => 'standalone_deterministic',
            'ranked_lists' => $rankedLists,
        ];
    }

    private function isPrivateOrMetadataIp(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return true;
        }

        if (strlen($packed) === 4) {
            return $this->isBlockedIpv4($packed);
        }

        if (strlen($packed) === 16) {
            // Check IPv4-mapped IPv6 ::ffff:0:0/96
            if (substr($packed, 0, 12) === str_repeat("\x00", 10) . "\xff\xff") {
                return $this->isBlockedIpv4(substr($packed, 12, 4));
            }

            // ::1 loopback or :: unspecified
            if ($packed === str_repeat("\x00", 15) . "\x01" || $packed === str_repeat("\x00", 16)) {
                return true;
            }

            $firstByte = ord($packed[0]);
            $secondByte = ord($packed[1]);

            // fc00::/7 (Unique Local)
            if (($firstByte & 0xfe) === 0xfc) {
                return true;
            }

            // fe80::/10 (Link-Local)
            if ($firstByte === 0xfe && ($secondByte & 0xc0) === 0x80) {
                return true;
            }
        }

        return false;
    }

    private function isBlockedIpv4(string $packed): bool
    {
        $b0 = ord($packed[0]);
        $b1 = ord($packed[1]);

        // 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8
        if ($b0 === 0 || $b0 === 10 || $b0 === 127) {
            return true;
        }

        // 172.16.0.0/12
        if ($b0 === 172 && $b1 >= 16 && $b1 <= 31) {
            return true;
        }

        // 192.168.0.0/16
        if ($b0 === 192 && $b1 === 168) {
            return true;
        }

        // 169.254.0.0/16 (Link-local & cloud metadata)
        if ($b0 === 169 && $b1 === 254) {
            return true;
        }

        // 100.64.0.0/10 (CGNAT)
        if ($b0 === 100 && $b1 >= 64 && $b1 <= 127) {
            return true;
        }

        return false;
    }
}
