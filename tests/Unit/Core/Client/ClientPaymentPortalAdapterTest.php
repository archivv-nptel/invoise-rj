<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Client;

use Core\Client\CircuitBreaker;
use Core\Client\ClientSelfServicePaymentPortalsAdapter;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClientPaymentPortalAdapterTest extends TestCase
{
    private string $tempDir = '';
    private string $certPath = '';
    private string $keyPath = '';
    private string $caPath = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r20_f05_adapter_' . bin2hex(random_bytes(8));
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

    public function testStandaloneL1ModeDispatchesLocallyWithoutExternalTransport(): void
    {
        $called = 0;
        $adapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_STANDALONE_L1,
            httpClient: static function () use (&$called): array {
                $called++;
                return ['status' => 200, 'body' => '{}', 'headers' => []];
            }
        );

        $result = $adapter->dispatch(['invoice_id' => 'inv_1'], 'corr-l1');
        $this->assertTrue($result['ok']);
        $this->assertFalse($result['degraded_fallback_used'] ?? false);
        $this->assertSame(0, $called);
    }

    public function testMtlsSidecarDispatchSucceedsWithAllowlistedHost(): void
    {
        $adapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.portal.internal/v1/verify',
            allowedHosts: ['sidecar.portal.internal'],
            mtlsConfig: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            httpClient: static fn (): array => [
                'status' => 200,
                'body' => '{"decision":"ALLOW","verified":true}',
                'headers' => [],
            ],
            hostResolver: static fn (string $host): array => ['198.51.100.42'],
            sleeper: static function (): void {}
        );

        $result = $adapter->dispatch(['invoice_id' => 'inv_mtls'], 'corr-mtls');
        $this->assertTrue($result['ok']);
        $this->assertSame('ALLOW', $result['data']['decision'] ?? null);
    }

    #[DataProvider('retryableStatusProvider')]
    public function testRetriesOn429And5xxAndSucceedsOnRecovery(int $status): void
    {
        $attempts = 0;
        $adapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.portal.internal/v1/verify',
            allowedHosts: ['sidecar.portal.internal'],
            mtlsConfig: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            maxRetries: 3,
            httpClient: static function () use (&$attempts, $status): array {
                $attempts++;
                if ($attempts <= 2) {
                    return ['status' => $status, 'body' => 'retryable', 'headers' => []];
                }
                return ['status' => 200, 'body' => '{"decision":"ALLOW"}', 'headers' => []];
            },
            hostResolver: static fn (string $host): array => ['198.51.100.42'],
            sleeper: static function (): void {}
        );

        $result = $adapter->dispatch(['invoice_id' => 'inv_retry'], 'corr-retry');
        $this->assertTrue($result['ok']);
        $this->assertSame(3, $attempts);
    }

    /**
     * @return array<string, array{int}>
     */
    public static function retryableStatusProvider(): array
    {
        return [
            'rate limited 429' => [429],
            'internal server error 500' => [500],
            'bad gateway 502' => [502],
            'service unavailable 503' => [503],
            'gateway timeout 504' => [504],
        ];
    }

    #[DataProvider('nonRetryableStatusProvider')]
    public function testDoesNotRetryOnNonRetryable4xx(int $status): void
    {
        $attempts = 0;
        $adapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.portal.internal/v1/verify',
            allowedHosts: ['sidecar.portal.internal'],
            mtlsConfig: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            maxRetries: 3,
            httpClient: static function () use (&$attempts, $status): array {
                $attempts++;
                return ['status' => $status, 'body' => 'client error', 'headers' => []];
            },
            hostResolver: static fn (string $host): array => ['198.51.100.42'],
            sleeper: static function (): void {}
        );

        $result = $adapter->dispatch(['invoice_id' => 'inv_4xx'], 'corr-4xx');
        $this->assertFalse($result['ok']);
        $this->assertSame(1, $attempts);
        $this->assertFalse($result['ok']);
    }

    /**
     * @return array<string, array{int}>
     */
    public static function nonRetryableStatusProvider(): array
    {
        return [
            'bad request 400' => [400],
            'unauthorized 401' => [401],
            'forbidden 403' => [403],
            'not found 404' => [404],
            'unprocessable 422' => [422],
        ];
    }

    public function testCircuitBreakerOpensAndShortCircuitsWithProviderUnavailable(): void
    {
        $now = 2000.0;
        $cb = new CircuitBreaker(
            failureThreshold: 2,
            openTimeoutSeconds: 30.0,
            clock: static function () use (&$now): float {
                return $now;
            }
        );

        $adapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.portal.internal/v1/verify',
            allowedHosts: ['sidecar.portal.internal'],
            mtlsConfig: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            circuitBreaker: $cb,
            maxRetries: 0,
            httpClient: static fn (): array => ['status' => 503, 'body' => 'down', 'headers' => []],
            hostResolver: static fn (string $host): array => ['198.51.100.42'],
            sleeper: static function (): void {}
        );

        $adapter->dispatch(['invoice_id' => 'inv_cb1'], 'corr-cb1');
        $adapter->dispatch(['invoice_id' => 'inv_cb2'], 'corr-cb2');
        $this->assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());

        $res = $adapter->dispatch(['invoice_id' => 'inv_cb3'], 'corr-cb3');
        $this->assertFalse($res['ok']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $res['error_code'] ?? ($res['error_envelope']['error_code'] ?? null));

        $now += 31.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
    }

    #[DataProvider('ssrfCasesProvider')]
    public function testSsrfBlocksUnsafeEndpointsAndEmptyAllowlist(
        string $endpoint,
        array $allowedHosts,
        array $resolvedIps
    ): void {
        $adapter = new ClientSelfServicePaymentPortalsAdapter(
            mode: ClientSelfServicePaymentPortalsAdapter::MODE_MTLS_SIDECAR,
            endpoint: $endpoint,
            allowedHosts: $allowedHosts,
            mtlsConfig: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            hostResolver: static fn (string $host): array => $resolvedIps
        );

        $this->expectException(InvalidArgumentException::class);
        $adapter->validateEndpoint($endpoint);
    }

    /**
     * @return array<string, array{string, list<string>, list<string>}>
     */
    public static function ssrfCasesProvider(): array
    {
        return [
            'plain http' => ['http://sidecar.portal.internal/v1/verify', ['sidecar.portal.internal'], ['198.51.100.10']],
            'loopback' => ['https://sidecar.portal.internal/v1/verify', ['sidecar.portal.internal'], ['127.0.0.1']],
            'private 10.x' => ['https://sidecar.portal.internal/v1/verify', ['sidecar.portal.internal'], ['10.0.0.5']],
            'metadata 169.254' => ['https://sidecar.portal.internal/v1/verify', ['sidecar.portal.internal'], ['169.254.169.254']],
            'unlisted host' => ['https://evil.example.com/v1/verify', ['sidecar.portal.internal'], ['198.51.100.10']],
            'empty allowlist' => ['https://sidecar.portal.internal/v1/verify', [], ['198.51.100.10']],
        ];
    }
}
