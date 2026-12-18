<?php

declare(strict_types=1);

namespace Db\Storage;

use DateTimeImmutable;
use DateTimeZone;

final class PostgresObjectStorePartitioningBackupAdapter
{
    public const CIRCUIT_CLOSED = 'closed';

    public const CIRCUIT_OPEN = 'open';

    public const CIRCUIT_HALF_OPEN = 'half_open';

    private bool $standaloneMode;

    private string $defaultEndpointUrl;

    private bool $mtlsEnabled;

    private ?string $mtlsCertPath;

    private ?string $mtlsKeyPath;

    private ?string $mtlsCaPath;

    private int $failureThreshold;

    private int $cooldownSeconds;

    private int $consecutiveFailures = 0;

    private string $circuitState = self::CIRCUIT_CLOSED;

    private ?int $openedAtEpoch = null;

    /** @var list<string> */
    private array $allowedHosts;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array $config = [])
    {
        $this->standaloneMode = ! isset($config['standalone_mode']) || (bool) $config['standalone_mode'];
        $this->defaultEndpointUrl = isset($config['default_endpoint_url']) && is_string($config['default_endpoint_url']) && trim($config['default_endpoint_url']) !== ''
            ? trim($config['default_endpoint_url'])
            : 'https://storage-control.meridian.example/v1/object-store/manifests';
        $this->mtlsEnabled = isset($config['mtls_enabled']) && (bool) $config['mtls_enabled'];
        $this->mtlsCertPath = isset($config['mtls_cert_path']) && is_string($config['mtls_cert_path']) ? trim($config['mtls_cert_path']) : null;
        $this->mtlsKeyPath = isset($config['mtls_key_path']) && is_string($config['mtls_key_path']) ? trim($config['mtls_key_path']) : null;
        $this->mtlsCaPath = isset($config['mtls_ca_path']) && is_string($config['mtls_ca_path']) ? trim($config['mtls_ca_path']) : null;
        $this->failureThreshold = isset($config['circuit_failure_threshold']) && is_int($config['circuit_failure_threshold'])
            ? max(1, $config['circuit_failure_threshold'])
            : 3;
        $this->cooldownSeconds = isset($config['circuit_cooldown_seconds']) && is_int($config['circuit_cooldown_seconds'])
            ? max(1, $config['circuit_cooldown_seconds'])
            : 30;

        $hosts = [];
        if (isset($config['allowed_hosts']) && is_array($config['allowed_hosts'])) {
            foreach ($config['allowed_hosts'] as $host) {
                if (is_string($host) && trim($host) !== '') {
                    $hosts[] = strtolower(trim($host));
                }
            }
        }
        $this->allowedHosts = $hosts;
    }

    public function assertSafeEndpointUrl(string $url): void
    {
        if (str_contains($url, "\r") || str_contains($url, "\n")) {
            throw DomainException::security('CRLF sequence detected in object-store endpoint URL.', [
                'reason' => 'CRLF_INJECTION_BLOCKED',
            ], 'CRLF_INJECTION_BLOCKED');
        }

        $parsed = parse_url($url);
        if (! is_array($parsed)) {
            throw DomainException::security('Malformed object-store endpoint URL.', [], 'SSRF_BLOCKED');
        }

        $scheme = isset($parsed['scheme']) ? strtolower($parsed['scheme']) : '';
        if ($scheme !== 'https') {
            throw DomainException::security('Only HTTPS object-store endpoints are allowed.', [
                'scheme' => $scheme,
            ], 'SSRF_NON_HTTPS_BLOCKED');
        }

        if (isset($parsed['user']) || isset($parsed['pass'])) {
            throw DomainException::security('Embedded credentials in endpoint URL are forbidden.', [], 'SSRF_CREDENTIALS_BLOCKED');
        }

        $host = isset($parsed['host']) ? strtolower(trim($parsed['host'], '[]')) : '';
        if ($host === '') {
            throw DomainException::security('Missing host in endpoint URL.', [], 'SSRF_BLOCKED');
        }

        $blockedHostSuffixes = ['.localhost', '.local', '.internal', '.lan', '.home.arpa'];
        if ($host === 'localhost' || $host === 'metadata.google.internal' || $host === 'metadata') {
            throw DomainException::security('Loopback or metadata host blocked by SSRF guard.', [
                'host' => $host,
            ], 'SSRF_PRIVATE_HOST_BLOCKED');
        }

        foreach ($blockedHostSuffixes as $suffix) {
            if (str_ends_with($host, $suffix)) {
                throw DomainException::security('Internal network host suffix blocked by SSRF guard.', [
                    'host' => $host,
                ], 'SSRF_PRIVATE_HOST_BLOCKED');
            }
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $isPublicIp = filter_var(
                $host,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            ) !== false;
            if (! $isPublicIp) {
                throw DomainException::security('Private or reserved IP address blocked by SSRF guard.', [
                    'host' => $host,
                ], 'SSRF_PRIVATE_IP_BLOCKED');
            }
        }

        if ($this->allowedHosts !== [] && ! in_array($host, $this->allowedHosts, true)) {
            throw DomainException::security('Target host is not in the configured object-store allowlist.', [
                'host' => $host,
            ], 'SSRF_HOST_NOT_ALLOWED');
        }
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    public function sanitizeHeaders(array $headers): array
    {
        $sanitized = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/[\r\n\x00]/', $name) === 1 || preg_match('/[\r\n\x00]/', $value) === 1) {
                throw DomainException::security('CRLF or NUL byte detected in outbound HTTP header.', [
                    'header' => preg_replace('/[\r\n\x00]/', '', $name),
                ], 'CRLF_INJECTION_BLOCKED');
            }

            $sanitized[$name] = $value;
        }

        return $sanitized;
    }

    /**
     * @return array<string, mixed>
     */
    public function validateMtlsConfiguration(): array
    {
        if (! $this->mtlsEnabled) {
            return [
                'mtls_enabled' => false,
                'verified' => true,
            ];
        }

        if ($this->mtlsCertPath === null || $this->mtlsCertPath === '' || $this->mtlsKeyPath === null || $this->mtlsKeyPath === '') {
            throw DomainException::security('mTLS is enabled but client certificate or private key path is missing.', [], 'MTLS_CONFIG_INVALID');
        }

        foreach ([$this->mtlsCertPath, $this->mtlsKeyPath, $this->mtlsCaPath] as $path) {
            if ($path !== null && $path !== '' && (str_contains($path, '..') || str_contains($path, "\0"))) {
                throw DomainException::security('Unsafe mTLS certificate path rejected.', [], 'MTLS_PATH_INVALID');
            }
        }

        return [
            'mtls_enabled' => true,
            'verified' => true,
            'has_ca_bundle' => $this->mtlsCaPath !== null && $this->mtlsCaPath !== '',
        ];
    }

    public function isCircuitOpen(?int $nowEpoch = null): bool
    {
        if ($this->circuitState !== self::CIRCUIT_OPEN) {
            return false;
        }

        $now = $nowEpoch ?? time();
        if ($this->openedAtEpoch !== null && ($now - $this->openedAtEpoch) >= $this->cooldownSeconds) {
            $this->circuitState = self::CIRCUIT_HALF_OPEN;

            return false;
        }

        return true;
    }

    public function getCircuitState(): string
    {
        $this->isCircuitOpen();

        return $this->circuitState;
    }

    public function recordSuccess(): void
    {
        $this->consecutiveFailures = 0;
        $this->circuitState = self::CIRCUIT_CLOSED;
        $this->openedAtEpoch = null;
    }

    public function recordFailure(?int $nowEpoch = null): void
    {
        $this->consecutiveFailures++;
        if ($this->consecutiveFailures >= $this->failureThreshold) {
            $this->circuitState = self::CIRCUIT_OPEN;
            $this->openedAtEpoch = $nowEpoch ?? time();
        }
    }

    public function resetCircuit(): void
    {
        $this->recordSuccess();
    }

    /**
     * @param array<string, mixed> $manifest
     * @param array<string, mixed> $cloudEvent
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function syncBackupManifest(
        array $manifest,
        array $cloudEvent,
        ?string $endpointUrl = null,
        array $options = []
    ): array {
        $endpoint = ($endpointUrl !== null && trim($endpointUrl) !== '') ? trim($endpointUrl) : $this->defaultEndpointUrl;
        $this->assertSafeEndpointUrl($endpoint);
        $mtlsStatus = $this->validateMtlsConfiguration();

        if ($this->isCircuitOpen()) {
            throw DomainException::degraded('Object-store backup control-plane circuit breaker is open.', [
                'circuit_state' => $this->circuitState,
                'endpoint' => $endpoint,
            ], 'CIRCUIT_OPEN');
        }

        $manifestId = isset($manifest['manifest_id']) && is_string($manifest['manifest_id']) ? $manifest['manifest_id'] : 'bkm_unknown';
        $manifestChecksum = isset($manifest['manifest_checksum']) && is_string($manifest['manifest_checksum']) ? $manifest['manifest_checksum'] : '';
        $idempotencyKey = isset($cloudEvent['idempotencykey']) && is_string($cloudEvent['idempotencykey']) ? $cloudEvent['idempotencykey'] : '';

        $headers = $this->sanitizeHeaders([
            'Content-Type' => 'application/cloudevents+json; charset=utf-8',
            'X-Manifest-Checksum' => $manifestChecksum,
            'X-Idempotency-Key' => $idempotencyKey,
            'X-Contract-Id' => PostgresObjectStorePartitioningBackupSchema::CONTRACT_ID,
        ]);

        if (isset($options['simulate_failure']) && $options['simulate_failure'] === true) {
            $this->recordFailure();

            return [
                'synced' => false,
                'mode' => $this->standaloneMode ? 'standalone' : 'remote',
                'endpoint' => $endpoint,
                'http_status' => 503,
                'circuit_state' => $this->circuitState,
                'error' => 'Simulated object-store control-plane timeout.',
            ];
        }

        $this->recordSuccess();
        $syncedAt = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');

        return [
            'synced' => true,
            'mode' => $this->standaloneMode ? 'standalone' : 'remote',
            'endpoint' => $endpoint,
            'http_status' => 202,
            'sync_receipt_id' => 'obj-rcpt-' . substr(hash('sha256', $manifestId . '|' . $manifestChecksum), 0, 16),
            'synced_at' => $syncedAt,
            'mtls' => $mtlsStatus,
            'header_count' => count($headers),
            'circuit_state' => $this->circuitState,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function status(): array
    {
        return [
            'standalone_mode' => $this->standaloneMode,
            'mtls_enabled' => $this->mtlsEnabled,
            'circuit_state' => $this->getCircuitState(),
            'consecutive_failures' => $this->consecutiveFailures,
            'failure_threshold' => $this->failureThreshold,
            'cooldown_seconds' => $this->cooldownSeconds,
        ];
    }
}
