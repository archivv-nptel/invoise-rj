<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Ts;

use Core\Ts\CircuitBreaker;
use Core\Ts\TsBillingMeteringSidecarApiAdapter;
use PHPUnit\Framework\TestCase;

final class TsBillingMeteringAdapterTest extends TestCase
{
    /** @var list<string> */
    private array $tempFiles = [];

    protected function tearDown(): void
    {
        foreach ($this->tempFiles as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }
        $this->tempFiles = [];

        parent::tearDown();
    }

    private function createTempPemFile(string $prefix, string $content): string
    {
        $path = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR)
            . DIRECTORY_SEPARATOR
            . $prefix
            . '_'
            . bin2hex(random_bytes(8))
            . '.pem';
        file_put_contents($path, $content);
        $this->tempFiles[] = $path;

        return $path;
    }

    private function assertThrows(callable $fn): \Throwable
    {
        try {
            $fn();
        } catch (\Throwable $e) {
            return $e;
        }

        $this->fail('Expected exception was not thrown.');
    }

    public function test_adapter_constants_match_sla_and_error_contract(): void
    {
        $this->assertSame(1500, TsBillingMeteringSidecarApiAdapter::CONNECT_TIMEOUT_MS);
        $this->assertSame(5000, TsBillingMeteringSidecarApiAdapter::SYNC_TIMEOUT_MS);
        $this->assertSame(30000, TsBillingMeteringSidecarApiAdapter::MEDIA_PDF_TIMEOUT_MS);
        $this->assertSame(3, TsBillingMeteringSidecarApiAdapter::MAX_RETRIES);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', TsBillingMeteringSidecarApiAdapter::ERROR_CODE_UNAVAILABLE);
    }

    public function test_standalone_l1_mode_succeeds_locally_with_zero_network_calls(): void
    {
        $transportCalled = false;
        $transport = static function () use (&$transportCalled): array {
            $transportCalled = true;
            return ['status' => 200, 'body' => '{}'];
        };

        $adapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'standalone_l1',
                'endpoint' => '',
                'require_mtls' => false,
            ],
            transport: $transport,
            sleeper: static function (int $ms): void {
            }
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-l1', 'total_minor' => 1000], 'corr-l1-001');
        $this->assertFalse($transportCalled);
        $this->assertTrue($result['ok']);
        $this->assertFalse($result['degraded_fallback_used'] ?? false);
    }

    public function test_timeouts_are_passed_correctly_for_sync_and_media_pdf_calls(): void
    {
        $capturedOptions = [];
        $transport = static function (string $method, string $url, array $headers, ?string $body, array $options) use (&$capturedOptions): array {
            $capturedOptions[] = $options;
            return ['status' => 200, 'body' => '{"accepted":true}'];
        };

        $adapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            transport: $transport,
            sleeper: static function (int $ms): void {
            }
        );

        $adapter->dispatch(['tenant_id' => 'tenant-a'], 'corr-sync', false);
        $adapter->dispatch(['tenant_id' => 'tenant-a'], 'corr-pdf', true);

        $this->assertCount(2, $capturedOptions);
        $this->assertSame(1.5, $capturedOptions[0]['connect_timeout']);
        $this->assertSame(5.0, $capturedOptions[0]['timeout']);
        $this->assertSame(1.5, $capturedOptions[1]['connect_timeout']);
        $this->assertSame(30.0, $capturedOptions[1]['timeout']);
    }

    public function test_three_jittered_retries_on_429_and_503_before_succeeding_on_attempt_4(): void
    {
        $attempts = 0;
        $sleepDurations = [];

        $transport = static function () use (&$attempts): array {
            $attempts++;
            if ($attempts === 1) {
                return ['status' => 429, 'body' => '{"error":"rate_limited"}'];
            }
            if ($attempts === 2 || $attempts === 3) {
                return ['status' => 503, 'body' => '{"error":"temporarily_unavailable"}'];
            }

            return ['status' => 200, 'body' => json_encode(['accepted' => true, 'attempt' => $attempts], JSON_THROW_ON_ERROR)];
        };

        $adapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            transport: $transport,
            sleeper: static function (int $ms) use (&$sleepDurations): void {
                $sleepDurations[] = $ms;
            }
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-retry'], 'corr-retry-ok');
        $this->assertSame(4, $attempts);
        $this->assertCount(3, $sleepDurations);
        $this->assertTrue($result['ok']);
    }

    public function test_exhausted_retries_return_canonical_unavailable_envelope(): void
    {
        $attempts = 0;
        $transport = static function () use (&$attempts): array {
            $attempts++;
            return ['status' => 503, 'body' => '{"error":"upstream_down"}'];
        };

        $adapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            transport: $transport,
            sleeper: static function (int $ms): void {
            }
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-fail'], 'corr-exhaust-001');
        $this->assertSame(4, $attempts);
        $this->assertFalse($result['ok']);
        $this->assertTrue($result['degraded_fallback_used']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $result['error_envelope']['code']);
        $this->assertTrue($result['error_envelope']['retryable']);
        $this->assertSame('corr-exhaust-001', $result['error_envelope']['correlation_id']);
    }

    public function test_circuit_breaker_opens_after_5_failures_and_short_circuits_fast(): void
    {
        $now = 5000.0;
        $clock = static function () use (&$now): float {
            return $now;
        };
        $breaker = new CircuitBreaker(5, 30.0, 15.0, $clock);

        $transportCalls = 0;
        $shouldSucceed = false;

        $transport = static function (string $url) use (&$transportCalls, &$shouldSucceed): array {
            $transportCalls++;
            if ($shouldSucceed) {
                return ['status' => 200, 'body' => '{"status":"ok"}'];
            }

            return ['status' => 503, 'body' => '{"error":"down"}'];
        };

        $adapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            circuitBreaker: $breaker,
            transport: $transport,
            sleeper: static function (int $ms): void {
            }
        );

        // 5 consecutive failed dispatches open the circuit breaker
        for ($i = 1; $i <= 5; $i++) {
            $res = $adapter->dispatch(['tenant_id' => 'tenant-cb'], "corr-cb-{$i}");
            $this->assertFalse($res['ok']);
        }
        $this->assertSame('OPEN', $adapter->getCircuitBreaker()->getState());

        $callsBeforeShortCircuit = $transportCalls;
        $startNs = hrtime(true);
        $shortCircuited = $adapter->dispatch(['tenant_id' => 'tenant-cb'], 'corr-cb-open');
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000;

        $this->assertSame($callsBeforeShortCircuit, $transportCalls);
        $this->assertLessThan(50.0, $elapsedMs);
        $this->assertFalse($shortCircuited['ok']);
        $this->assertTrue($shortCircuited['degraded_fallback_used']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $shortCircuited['error_envelope']['code']);

        // Advance 16s -> /healthz probe permitted
        $now += 16.0;
        $this->assertTrue($adapter->getCircuitBreaker()->shouldRunHealthProbe());
        $shouldSucceed = true;
        $probe = $adapter->probeHealth('corr-cb-probe');
        $this->assertTrue($probe['ok']);

        // Advance to 31s total -> HALF_OPEN -> successful dispatch closes breaker
        $now += 15.0;
        $recovered = $adapter->dispatch(['tenant_id' => 'tenant-cb'], 'corr-cb-recover');
        $this->assertTrue($recovered['ok']);
        $this->assertSame('CLOSED', $adapter->getCircuitBreaker()->getState());
    }

    public function test_ssrf_boundary_rejects_unsafe_endpoints_and_allows_valid_https(): void
    {
        $adapter = new TsBillingMeteringSidecarApiAdapter([
            'mode' => 'standalone',
            'require_mtls' => false,
        ]);

        $unsafeEndpoints = [
            'http://billing-sidecar.meridian.example/v1/meter',
            'file:///etc/passwd',
            'https://169.254.169.254/latest/meta-data',
            'https://127.0.0.1:8443/v1/meter',
            'https://10.0.0.5/v1/meter',
            'https://user:pass@sidecar.internal/v1/meter',
            "https://sidecar.meridian.example/v1/meter\r\nX-Injected: true",
        ];

        foreach ($unsafeEndpoints as $endpoint) {
            $this->assertThrows(fn () => $adapter->validateEndpoint($endpoint));
        }

        $adapter->validateEndpoint('https://billing-sidecar.meridian.example/v1/meter');
        $this->assertTrue(true);
    }

    public function test_mtls_boundary_validation_uses_sys_get_temp_dir(): void
    {
        // Missing cert/key/ca when require_mtls=true
        $missingAdapter = new TsBillingMeteringSidecarApiAdapter([
            'mode' => 'mtls_sidecar',
            'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
            'require_mtls' => true,
            'cert_path' => '',
            'key_path' => '',
            'ca_path' => '',
        ]);
        $this->assertThrows(fn () => $missingAdapter->validateMtlsConfig());

        // Path traversal rejected
        $traversalAdapter = new TsBillingMeteringSidecarApiAdapter([
            'mode' => 'mtls_sidecar',
            'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
            'require_mtls' => true,
            'cert_path' => sys_get_temp_dir() . '/../secret.pem',
            'key_path' => sys_get_temp_dir() . '/../key.pem',
            'ca_path' => sys_get_temp_dir() . '/../ca.pem',
        ]);
        $this->assertThrows(fn () => $traversalAdapter->validateMtlsConfig());

        // Valid temporary cert/key/ca files accepted
        $certFile = $this->createTempPemFile('r20_f01_cert', "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n");
        $keyFile = $this->createTempPemFile('r20_f01_key', "-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n");
        $caFile = $this->createTempPemFile('r20_f01_ca', "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n");

        $validAdapter = new TsBillingMeteringSidecarApiAdapter([
            'mode' => 'mtls_sidecar',
            'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
            'require_mtls' => true,
            'cert_path' => $certFile,
            'key_path' => $keyFile,
            'ca_path' => $caFile,
        ]);
        $validAdapter->validateMtlsConfig();

        $envelope = $validAdapter->buildErrorEnvelope('corr-env-001', true, true);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $envelope['code']);
        $this->assertTrue($envelope['retryable']);
        $this->assertSame('corr-env-001', $envelope['correlation_id']);
    }

    public function test_adapter_degraded_mode_non_retryable_400_and_transport_exceptions(): void
    {
        // Explicit degraded mode returns immediate offline fallback
        $degraded = new TsBillingMeteringSidecarApiAdapter(['mode' => 'degraded', 'require_mtls' => false]);
        $res = $degraded->dispatch(['tenant_id' => 't1'], 'corr-deg-1');
        $this->assertFalse($res['ok']);
        $this->assertTrue($res['degraded_fallback_used']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $res['error_envelope']['code']);

        // Non-retryable 400 fails immediately without retrying
        $calls400 = 0;
        $adapter400 = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
                'max_retries' => 3,
            ],
            transport: static function () use (&$calls400): array {
                $calls400++;
                return ['status' => 400, 'body' => ['error' => 'bad request']];
            },
            sleeper: static function (int $ms): void {
            }
        );
        $res400 = $adapter400->dispatch(['tenant_id' => 't1'], 'corr-400');
        $this->assertFalse($res400['ok']);
        $this->assertSame(1, $calls400);

        // Transport exception triggers retries and records failures
        $callsEx = 0;
        $adapterEx = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
                'max_retries' => 2,
            ],
            transport: static function () use (&$callsEx): array {
                $callsEx++;
                throw new \RuntimeException('connection reset');
            },
            sleeper: static function (int $ms): void {
            }
        );
        $resEx = $adapterEx->dispatch(['tenant_id' => 't1'], 'corr-ex');
        $this->assertFalse($resEx['ok']);
        $this->assertSame(3, $callsEx);

        // IPv6 loopback, ULA, and link-local SSRF rejection
        $ipv6Adapter = new TsBillingMeteringSidecarApiAdapter([
            'mode' => 'mtls_sidecar',
            'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
            'require_mtls' => false,
        ]);
        foreach (['https://[::1]/v1', 'https://[fc00::1]/v1', 'https://[fe80::1]/v1', 'https://localhost/v1'] as $badUrl) {
            $this->assertThrows(fn () => $ipv6Adapter->validateEndpoint($badUrl));
        }

        // Media-PDF dispatch uses 30000ms timeout
        $capturedTimeout = null;
        $pdfAdapter = new TsBillingMeteringSidecarApiAdapter(
            config: [
                'mode' => 'mtls_sidecar',
                'endpoint' => 'https://billing-sidecar.meridian.example/v1/meter',
                'require_mtls' => false,
            ],
            transport: static function (string $method, string $url, array $headers, ?string $body, array $opts) use (&$capturedTimeout): array {
                $capturedTimeout = $opts['timeout'] ?? null;
                return ['status' => 200, 'body' => json_encode(['pdf_rendered' => true], JSON_THROW_ON_ERROR)];
            }
        );
        $pdfRes = $pdfAdapter->dispatch(['tenant_id' => 't1'], 'corr-pdf', true);
        $this->assertTrue($pdfRes['ok']);
        $this->assertSame(30.0, $capturedTimeout);

        // Standalone health probe returns healthy
        $standalone = new TsBillingMeteringSidecarApiAdapter(['mode' => 'standalone', 'require_mtls' => false]);
        $health = $standalone->probeHealth('corr-health-standalone');
        $this->assertTrue($health['ok']);
    }
}
