<?php

declare(strict_types=1);

namespace Search\Meili;

use Throwable;

final class R24HybridLexicalVectorSearchAdapterAdapter
{
    private bool $standaloneMode;
    private ?string $vectorEndpoint;
    private bool $mtlsEnabled;
    private ?string $clientCertPath;
    private ?string $clientKeyPath;
    private ?string $caBundlePath;

    /** @var list<string> */
    private array $allowedHosts;

    private int $timeoutMs;
    private int $failureThreshold;
    private int $resetTimeoutSeconds;

    private int $consecutiveFailures = 0;
    private ?float $circuitOpenedAt = null;

    /** @var (callable(string, array<string, mixed>, array<string, string>, int): array<string, mixed>)|null */
    private $transport;

    /**
     * @param list<string> $allowedHosts
     * @param (callable(string, array<string, mixed>, array<string, string>, int): array<string, mixed>)|null $transport
     */
    public function __construct(
        bool $standaloneMode = true,
        ?string $vectorEndpoint = null,
        bool $mtlsEnabled = false,
        ?string $clientCertPath = null,
        ?string $clientKeyPath = null,
        ?string $caBundlePath = null,
        array $allowedHosts = [],
        int $timeoutMs = 200,
        int $failureThreshold = 3,
        int $resetTimeoutSeconds = 30,
        ?callable $transport = null
    ) {
        $this->standaloneMode = $standaloneMode;
        $this->vectorEndpoint = $vectorEndpoint !== null && trim($vectorEndpoint) !== '' ? trim($vectorEndpoint) : null;
        $this->mtlsEnabled = $mtlsEnabled;
        $this->clientCertPath = $clientCertPath;
        $this->clientKeyPath = $clientKeyPath;
        $this->caBundlePath = $caBundlePath;
        $this->allowedHosts = array_map('strtolower', $allowedHosts);
        $this->timeoutMs = max(25, min(450, $timeoutMs));
        $this->failureThreshold = max(1, $failureThreshold);
        $this->resetTimeoutSeconds = max(1, $resetTimeoutSeconds);
        $this->transport = $transport;
    }

    public function isStandaloneMode(): bool
    {
        return $this->standaloneMode || $this->vectorEndpoint === null;
    }

    /**
     * @return array{state: string, consecutive_failures: int, failure_threshold: int}
     */
    public function circuitState(): array
    {
        $state = 'closed';
        if ($this->circuitOpenedAt !== null) {
            $elapsed = microtime(true) - $this->circuitOpenedAt;
            $state = $elapsed >= (float) $this->resetTimeoutSeconds ? 'half_open' : 'open';
        }

        return [
            'state' => $state,
            'consecutive_failures' => $this->consecutiveFailures,
            'failure_threshold' => $this->failureThreshold,
        ];
    }

    public function validateEndpointUrl(string $url): void
    {
        if (preg_match('/[\r\n\0]/', $url) === 1) {
            throw DomainException::ssrfBlocked('CRLF or null-byte injection detected in vector search endpoint URL.');
        }

        $parsed = parse_url($url);
        if (!is_array($parsed)) {
            throw DomainException::ssrfBlocked('Malformed vector search endpoint URL.');
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw DomainException::ssrfBlocked('Vector search endpoint must use HTTPS.', [
                'scheme' => $scheme,
            ]);
        }

        if (isset($parsed['user']) || isset($parsed['pass'])) {
            throw DomainException::ssrfBlocked('Vector search endpoint must not embed credentials.');
        }

        $host = strtolower((string) ($parsed['host'] ?? ''));
        if ($host === '') {
            throw DomainException::ssrfBlocked('Vector search endpoint host is missing.');
        }

        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal')
        ) {
            throw DomainException::ssrfBlocked('Local or internal host blocked by SSRF policy.', [
                'host' => $host,
            ]);
        }

        $trimmedHost = trim($host, '[]');
        if (filter_var($trimmedHost, FILTER_VALIDATE_IP) !== false) {
            if (!$this->isPublicIp($trimmedHost)) {
                throw DomainException::ssrfBlocked('Private, loopback, or link-local IP blocked by SSRF policy.', [
                    'host' => $trimmedHost,
                ]);
            }
        }

        if ($this->allowedHosts !== [] && !in_array($host, $this->allowedHosts, true)) {
            throw DomainException::ssrfBlocked('Vector search endpoint host is not in the configured allowlist.', [
                'host' => $host,
            ]);
        }
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    public function sanitizeHeaders(array $headers): array
    {
        $clean = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/[\r\n\0]/', $name) === 1 || preg_match('/[\r\n\0]/', $value) === 1) {
                throw DomainException::validation('CRLF or null-byte injection detected in search adapter header.', [
                    'header' => $name,
                ]);
            }
            $trimmedName = trim($name);
            if ($trimmedName === '' || preg_match('/^[A-Za-z0-9-]+$/', $trimmedName) !== 1) {
                throw DomainException::validation('Invalid search adapter header name.', [
                    'header' => $name,
                ]);
            }
            $clean[$trimmedName] = trim($value);
        }

        return $clean;
    }

    public function validateMtlsConfig(): void
    {
        if (!$this->mtlsEnabled) {
            return;
        }

        $paths = [
            'client_cert_path' => $this->clientCertPath,
            'client_key_path' => $this->clientKeyPath,
            'ca_bundle_path' => $this->caBundlePath,
        ];

        foreach ($paths as $field => $path) {
            if ($path === null || trim($path) === '' || preg_match('/[\r\n\0]/', $path) === 1) {
                throw DomainException::validation('Invalid mTLS configuration path.', [
                    'field' => $field,
                ]);
            }
        }
    }

    /**
     * Queries the configured vector search backend or returns standalone acceptance
     * so local quantized ANN scoring runs deterministically.
     *
     * @param array<string, mixed> $envelope
     * @param array<string, string> $headers
     * @return array<string, mixed>
     */
    public function queryVectorBackend(array $envelope, array $headers = []): array
    {
        $sanitizedHeaders = $this->sanitizeHeaders($headers);

        if ($this->isStandaloneMode()) {
            return [
                'available' => true,
                'mode' => 'standalone',
                'mtls_verified' => false,
                'headers_count' => count($sanitizedHeaders),
                'vector_scores' => null,
                'circuit_state' => 'closed',
            ];
        }

        $endpoint = (string) $this->vectorEndpoint;
        $this->validateEndpointUrl($endpoint);
        $this->validateMtlsConfig();

        $state = $this->circuitState();
        if ($state['state'] === 'open') {
            throw DomainException::upstreamUnavailable('Vector search backend circuit breaker is open.', [
                'circuit_state' => 'open',
                'consecutive_failures' => $this->consecutiveFailures,
            ]);
        }

        try {
            if ($this->transport !== null) {
                $response = ($this->transport)($endpoint, $envelope, $sanitizedHeaders, $this->timeoutMs);
            } else {
                throw DomainException::upstreamUnavailable('No live vector HTTP transport configured in offline environment.');
            }

            $this->consecutiveFailures = 0;
            $this->circuitOpenedAt = null;

            $vectorScores = null;
            if (isset($response['vector_scores']) && is_array($response['vector_scores'])) {
                $parsedScores = [];
                foreach ($response['vector_scores'] as $docId => $score) {
                    if (is_string($docId) && is_numeric($score)) {
                        $parsedScores[$docId] = (float) $score;
                    }
                }
                $vectorScores = $parsedScores;
            }

            return [
                'available' => true,
                'mode' => 'meili_vector',
                'mtls_verified' => $this->mtlsEnabled,
                'endpoint' => $endpoint,
                'vector_scores' => $vectorScores,
                'upstream_response' => $response,
                'circuit_state' => 'closed',
            ];
        } catch (Throwable $e) {
            $this->recordFailure();

            if ($e instanceof DomainException) {
                throw $e;
            }

            throw DomainException::upstreamUnavailable('Vector search backend query failed: ' . $e->getMessage(), [
                'circuit_state' => $this->circuitState()['state'],
                'consecutive_failures' => $this->consecutiveFailures,
            ]);
        }
    }

    public function forceOpenCircuit(): void
    {
        $this->consecutiveFailures = $this->failureThreshold;
        $this->circuitOpenedAt = microtime(true);
    }

    private function recordFailure(): void
    {
        $this->consecutiveFailures++;
        if ($this->consecutiveFailures >= $this->failureThreshold) {
            $this->circuitOpenedAt = microtime(true);
        }
    }

    private function isPublicIp(string $ip): bool
    {
        if ($ip === '0.0.0.0' || $ip === '::' || $ip === '::1') {
            return false;
        }

        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }
}
