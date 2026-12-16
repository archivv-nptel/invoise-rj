<?php

declare(strict_types=1);

namespace Tests\Unit\Core\R26;

use Core\R26\CircuitBreaker;
use InvalidArgumentException;
use Core\R26\R26CrmDealToInvoiceAutoSyncAdapter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class R26CrmSyncAdapterTest extends TestCase
{
    private string $tempDir = '';
    private string $certPath = '';
    private string $keyPath = '';
    private string $caPath = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r26_adapter_' . bin2hex(random_bytes(8));
        mkdir($this->tempDir, 0700, true);
        $this->certPath = $this->tempDir . DIRECTORY_SEPARATOR . 'client.crt';
        $this->keyPath = $this->tempDir . DIRECTORY_SEPARATOR . 'client.key';
        $this->caPath = $this->tempDir . DIRECTORY_SEPARATOR . 'ca.crt';
        file_put_contents($this->certPath, 'CERT');
        file_put_contents($this->keyPath, 'KEY');
        file_put_contents($this->caPath, 'CA');
    }

    protected function tearDown(): void
    {
        foreach ([$this->certPath, $this->keyPath, $this->caPath] as $file) {
            if ($file !== '' && is_file($file)) {
                @unlink($file);
            }
        }
        if ($this->tempDir !== '' && is_dir($this->tempDir)) {
            @rmdir($this->tempDir);
        }
        parent::tearDown();
    }

    public function testStandaloneL1ExecutesLocallyWithoutRemoteTransport(): void
    {
        $called = 0;
        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_STANDALONE_L1,
            transport: static function () use (&$called): array {
                $called++;
                return ['status' => 200, 'body' => '{}', 'headers' => []];
            }
        );

        $result = $adapter->dispatch(['deal_id' => 'DL-L1-01'], 'corr-l1');
        $this->assertTrue($result['ok']);
        $this->assertFalse($result['degraded_fallback_used']);
        $this->assertSame(0, $called);
    }

    public function testMtlsSidecarSuccessPassesCertificatesAndDecodesResponse(): void
    {
        $capturedOptions = [];
        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.r26.internal/v1/extract',
            allowedHosts: ['sidecar.r26.internal'],
            mtls: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            transport: static function (string $method, string $url, array $payload, array $options) use (&$capturedOptions): array {
                $capturedOptions = $options;
                return [
                    'status' => 200,
                    'body' => json_encode(['raw_confidence' => 0.94, 'currency' => 'USD'], JSON_THROW_ON_ERROR),
                    'headers' => [],
                ];
            },
            dnsResolver: static fn (string $host): array => ['198.51.100.42']
        );

        $result = $adapter->dispatch(['deal_id' => 'DL-MTLS-01'], 'corr-mtls');
        $this->assertTrue($result['ok']);
        $this->assertSame(1, $result['attempts']);
        $this->assertSame(0.94, $result['data']['raw_confidence'] ?? null);
        $this->assertSame($this->certPath, $capturedOptions['mtls']['cert_path'] ?? null);
    }

    #[DataProvider('retryableStatusProvider')]
    public function testRetriesThreeTimesOn429And5xxThenSucceeds(int $errorStatus): void
    {
        $attempts = 0;
        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.r26.internal/v1/extract',
            allowedHosts: ['sidecar.r26.internal'],
            maxRetries: 3,
            mtls: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            transport: static function () use (&$attempts, $errorStatus): array {
                $attempts++;
                if ($attempts <= 3) {
                    return ['status' => $errorStatus, 'body' => 'transient', 'headers' => []];
                }
                return ['status' => 200, 'body' => '{"raw_confidence":0.91}', 'headers' => []];
            },
            dnsResolver: static fn (string $host): array => ['198.51.100.42']
        );

        $result = $adapter->dispatch(['deal_id' => 'DL-RETRY'], 'corr-retry');
        $this->assertTrue($result['ok']);
        $this->assertSame(4, $attempts);
    }

    /**
     * @return array<string, array{int}>
     */
    public static function retryableStatusProvider(): array
    {
        return [
            'rate_limited_429' => [429],
            'internal_error_500' => [500],
            'bad_gateway_502' => [502],
            'service_unavailable_503' => [503],
            'gateway_timeout_504' => [504],
        ];
    }

    #[DataProvider('nonRetryableStatusProvider')]
    public function testDoesNotRetryOnNonRetryable4xx(int $errorStatus): void
    {
        $attempts = 0;
        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.r26.internal/v1/extract',
            allowedHosts: ['sidecar.r26.internal'],
            maxRetries: 3,
            mtls: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            transport: static function () use (&$attempts, $errorStatus): array {
                $attempts++;
                return ['status' => $errorStatus, 'body' => 'client error', 'headers' => []];
            },
            dnsResolver: static fn (string $host): array => ['198.51.100.42']
        );

        $result = $adapter->dispatch(['deal_id' => 'DL-4XX'], 'corr-4xx');
        $this->assertFalse($result['ok']);
        $this->assertSame(1, $attempts);
        $this->assertTrue($result['degraded_fallback_used']);
    }

    /**
     * @return array<string, array{int}>
     */
    public static function nonRetryableStatusProvider(): array
    {
        return [
            'bad_request_400' => [400],
            'unauthorized_401' => [401],
            'forbidden_403' => [403],
            'not_found_404' => [404],
            'unprocessable_422' => [422],
        ];
    }

    public function testCircuitBreakerOpenHalfOpenAndHealthzRecovery(): void
    {
        $now = 5000.0;
        $cb = new CircuitBreaker(
            failureThreshold: 2,
            openTimeoutSeconds: 30.0,
            healthProbeIntervalSeconds: 15.0,
            clock: static function () use (&$now): float {
                return $now;
            }
        );

        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.r26.internal/v1/extract',
            allowedHosts: ['sidecar.r26.internal'],
            maxRetries: 0,
            mtls: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            circuitBreaker: $cb,
            transport: static fn (): array => ['status' => 503, 'body' => 'down', 'headers' => []],
            dnsResolver: static fn (string $host): array => ['198.51.100.42']
        );

        $adapter->dispatch(['deal_id' => 'DL-CB-1'], 'corr-cb-1');
        $adapter->dispatch(['deal_id' => 'DL-CB-2'], 'corr-cb-2');
        $this->assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());

        $shortCircuit = $adapter->dispatch(['deal_id' => 'DL-CB-3'], 'corr-cb-3');
        $this->assertFalse($shortCircuit['ok']);
        $this->assertSame(0, $shortCircuit['attempts']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $shortCircuit['error_envelope']['error_code'] ?? null);

        $now += 31.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
    }

    #[DataProvider('ssrfBlockedEndpointsProvider')]
    public function testSsrfBlocksInvalidSchemeLoopbackPrivateAndMetadataEndpoints(
        string $endpoint,
        array $allowedHosts,
        array $resolvedIps
    ): void {
        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_MTLS_SIDECAR,
            endpoint: $endpoint,
            allowedHosts: $allowedHosts,
            mtls: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            dnsResolver: static fn (string $host): array => $resolvedIps
        );

        $this->expectException(InvalidArgumentException::class);
        $adapter->validateEndpoint($endpoint);
    }

    /**
     * @return array<string, array{string, list<string>, list<string>}>
     */
    public static function ssrfBlockedEndpointsProvider(): array
    {
        return [
            'plain_http' => ['http://sidecar.r26.internal/v1/extract', ['sidecar.r26.internal'], ['198.51.100.10']],
            'loopback_v4' => ['https://sidecar.r26.internal/v1/extract', ['sidecar.r26.internal'], ['127.0.0.1']],
            'private_10' => ['https://sidecar.r26.internal/v1/extract', ['sidecar.r26.internal'], ['10.0.0.5']],
            'metadata_169' => ['https://sidecar.r26.internal/v1/extract', ['sidecar.r26.internal'], ['169.254.169.254']],
            'unlisted_host' => ['https://evil.example.com/v1/extract', ['sidecar.r26.internal'], ['198.51.100.10']],
            'empty_allowlist' => ['https://sidecar.r26.internal/v1/extract', [], ['198.51.100.10']],
        ];
    }
}
