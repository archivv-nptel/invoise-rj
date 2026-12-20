<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Recurring;

use Core\Recurring\CircuitBreaker;
use Core\Recurring\DomainException;
use Core\Recurring\RecurringSubscriptionUsageDunningAdapter;
use PHPUnit\Framework\TestCase;

final class RecurringDunningAdapterTest extends TestCase
{
    /** @var array{client_cert_path: string, client_key_path: string, ca_bundle_path: string} */
    private array $mtlsFiles = [
        'client_cert_path' => '',
        'client_key_path' => '',
        'ca_bundle_path' => '',
    ];

    protected function setUp(): void
    {
        parent::setUp();
        $cert = (string) tempnam(sys_get_temp_dir(), 'r20f03_cert_');
        $key = (string) tempnam(sys_get_temp_dir(), 'r20f03_key_');
        $ca = (string) tempnam(sys_get_temp_dir(), 'r20f03_ca_');
        file_put_contents($cert, 'DUMMY-CERT');
        file_put_contents($key, 'DUMMY-KEY');
        file_put_contents($ca, 'DUMMY-CA');
        $this->mtlsFiles = [
            'client_cert_path' => $cert,
            'client_key_path' => $key,
            'ca_bundle_path' => $ca,
        ];
    }

    protected function tearDown(): void
    {
        foreach ($this->mtlsFiles as $path) {
            if ($path !== '' && is_file($path)) {
                @unlink($path);
            }
        }
        parent::tearDown();
    }
    public function testStandaloneL1ModeExecutesLocallyWithoutNetwork(): void
    {
        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_STANDALONE_L1
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-alpha', 'subscription_id' => 'sub-1', 'lamport' => 1], 'corr-l1');
        $this->assertSame(RecurringSubscriptionUsageDunningAdapter::MODE_STANDALONE_L1, $result['mode']);
        $this->assertFalse($result['degraded_fallback_used']);
    }

    public function testSidecarModeSuccessWithInjectedTransport(): void
    {
        $calls = 0;
        $transport = static function (string $url, string $binaryPayload, array $options) use (&$calls): array {
            $calls++;
            return [
                'status' => 200,
                'body' => json_encode(['ok' => true, 'synced' => true], JSON_THROW_ON_ERROR),
                'headers' => ['content-type' => 'application/json'],
            ];
        };

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 3,
            mtls: $this->mtlsFiles,
            transport: $transport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-alpha', 'subscription_id' => 'sub-1'], 'corr-ok');
        $this->assertSame(1, $calls);
        $this->assertFalse($result['degraded_fallback_used']);
        $this->assertSame(RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR, $result['mode']);
    }

    public function testSidecarModeRetriesThreeTimesOn429And5xxThenSucceeds(): void
    {
        $attempts = 0;
        $transport = static function (string $url, string $binaryPayload, array $options) use (&$attempts): array {
            $attempts++;
            if ($attempts === 1) {
                return ['status' => 429, 'body' => '{"error":"rate_limited"}', 'headers' => []];
            }
            if ($attempts === 2) {
                return ['status' => 502, 'body' => '{"error":"bad_gateway"}', 'headers' => []];
            }
            if ($attempts === 3) {
                return ['status' => 503, 'body' => '{"error":"service_unavailable"}', 'headers' => []];
            }

            return ['status' => 200, 'body' => '{"ok":true}', 'headers' => []];
        };

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 3,
            mtls: $this->mtlsFiles,
            transport: $transport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-alpha', 'subscription_id' => 'sub-retry'], 'corr-retry');
        $this->assertSame(4, $attempts);
        $this->assertFalse($result['degraded_fallback_used']);
    }

    public function testSidecarModeDoesNotRetryNonRetryable4xx(): void
    {
        $attempts = 0;
        $transport = static function (string $url, string $binaryPayload, array $options) use (&$attempts): array {
            $attempts++;
            return ['status' => 400, 'body' => '{"error":"bad_request"}', 'headers' => []];
        };

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 3,
            mtls: $this->mtlsFiles,
            transport: $transport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );

        $result = $adapter->dispatch(['tenant_id' => 'tenant-alpha', 'subscription_id' => 'sub-4xx'], 'corr-4xx');
        $this->assertSame(1, $attempts);
        $this->assertTrue($result['degraded_fallback_used']);
        $this->assertSame(RecurringSubscriptionUsageDunningAdapter::ERROR_CODE_PROVIDER_UNAVAILABLE, $result['error_envelope']['code'] ?? null);
    }

    public function testDegradedModeCircuitBreakerTrippingAndHealthzProbe(): void
    {
        $now = 5000.0;
        $breaker = new CircuitBreaker(5, 30.0, 15.0, static function () use (&$now): float {
            return $now;
        });

        $healthy = false;
        $probeUrls = [];
        $transport = static function (string $url, string $binaryPayload, array $options) use (&$healthy, &$probeUrls): array {
            if (str_ends_with($url, '/healthz')) {
                $probeUrls[] = $url;
                return ['status' => $healthy ? 200 : 503, 'body' => '{"status":"ok"}', 'headers' => []];
            }

            return ['status' => $healthy ? 200 : 503, 'body' => '{"ok":true}', 'headers' => []];
        };

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 0,
            circuitBreaker: $breaker,
            mtls: $this->mtlsFiles,
            transport: $transport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );

        for ($i = 0; $i < 5; $i++) {
            $res = $adapter->dispatch(['tenant_id' => 'tenant-alpha', 'seq' => $i], 'corr-trip-' . $i);
            $this->assertTrue($res['degraded_fallback_used']);
            $this->assertSame(
                RecurringSubscriptionUsageDunningAdapter::ERROR_CODE_PROVIDER_UNAVAILABLE,
                $res['error_envelope']['code'] ?? null
            );
        }

        $this->assertSame(CircuitBreaker::STATE_OPEN, $breaker->getState());

        // Advance 31s (past open timeout + health probe interval) and make /healthz succeed
        $now = 5031.0;
        $healthy = true;
        $adapter->probeHealth('corr-probe-1');
        $this->assertNotEmpty($probeUrls);
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
    }

    public function testSsrfBlockingRejectsUnsafeSchemesLoopbackPrivateCidrMetadataIpv6ZoneIdAndNonAllowlisted(): void
    {
        $unsafeUrls = [
            'http://sidecar.meridian.internal/v1/sync',
            'https://127.0.0.1/v1/sync',
            'https://localhost/v1/sync',
            'https://10.0.0.5/v1/sync',
            'https://172.16.0.10/v1/sync',
            'https://192.168.1.25/v1/sync',
            'https://169.254.169.254/latest/meta-data/',
            'https://[::1]/v1/sync',
            'https://[fc00::1]/v1/sync',
            'https://[fe80::1%25eth0]/v1/sync',
            'https://evil.example.org/v1/sync',
        ];

        foreach ($unsafeUrls as $url) {
            $blocked = false;
            try {
                $adapter = new RecurringSubscriptionUsageDunningAdapter(
                    mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
                    endpoint: $url,
                    allowedHosts: ['sidecar.meridian.internal']
                );
                $adapter->validateEndpoint($url);
            } catch (DomainException $e) {
                $blocked = true;
                $this->assertGreaterThanOrEqual(400, $e->getHttpStatus());
            }
            $this->assertTrue($blocked, sprintf('Expected SSRF/allowlist rejection for URL: %s', $url));
        }
    }

    public function testMtlsCertificateValidationFailsClosedOnMissingPaths(): void
    {
        $missingDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'nonexistent_mtls_' . bin2hex(random_bytes(6));

        $this->expectException(DomainException::class);

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: [
                'client_cert_path' => $missingDir . DIRECTORY_SEPARATOR . 'client.crt',
                'client_key_path' => $missingDir . DIRECTORY_SEPARATOR . 'client.key',
                'ca_bundle_path' => $missingDir . DIRECTORY_SEPARATOR . 'ca.crt',
            ]
        );
        $adapter->validateMtlsConfig();
    }

    public function testWebSocketBinaryFrameEncodeDecodeRoundTripAndCorruptFrameRejection(): void
    {
        $adapter = new RecurringSubscriptionUsageDunningAdapter();

        $payload = [
            'tenant_id' => 'tenant-alpha',
            'subscription_id' => 'sub-ws-1',
            'lamport_clock' => 42,
            'usage_units' => '19.7500',
        ];

        $binaryFrame = $adapter->encodeBinaryFrame($payload);
        $this->assertNotEmpty($binaryFrame);

        $decoded = $adapter->decodeBinaryFrame($binaryFrame);
        $this->assertSame($payload, $decoded);

        $corruptFrames = [
            '',
            "\x00\x01",
            substr($binaryFrame, 0, max(1, strlen($binaryFrame) - 4)),
            $binaryFrame ^ str_repeat("\xFF", strlen($binaryFrame)),
        ];

        foreach ($corruptFrames as $corrupt) {
            $rejected = false;
            try {
                $adapter->decodeBinaryFrame($corrupt);
            } catch (DomainException $e) {
                $rejected = true;
                $this->assertSame(422, $e->getHttpStatus());
            }
            $this->assertTrue($rejected, 'Expected corrupt binary frame to be rejected.');
        }
    }

    public function testAdapterEdgeCasesModesObfuscatedIpsDnsAndTransportOptions(): void
    {
        // Invalid mode -> 422
        try {
            new RecurringSubscriptionUsageDunningAdapter(mode: 'invalid_mode');
            $this->fail('Expected DomainException for invalid mode.');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Degraded mode dispatch & probeHealth
        $degraded = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_DEGRADED
        );
        $this->assertSame(RecurringSubscriptionUsageDunningAdapter::MODE_DEGRADED, $degraded->getMode());
        $degRes = $degraded->dispatch(['tenant_id' => 't1'], 'corr-deg-mode');
        $this->assertTrue($degRes['degraded_fallback_used']);
        $degHealth = $degraded->probeHealth('corr-deg-health');
        $this->assertTrue($degHealth['degraded_fallback_used']);

        // Standalone L1 probeHealth & simulate_provider_outage
        $standalone = new RecurringSubscriptionUsageDunningAdapter();
        $l1Health = $standalone->probeHealth('corr-l1-health');
        $this->assertFalse($l1Health['degraded_fallback_used']);
        $simRes = $standalone->dispatch(['tenant_id' => 't1', 'simulate_provider_outage' => true], 'corr-sim');
        $this->assertTrue($simRes['degraded_fallback_used']);

        // Transport options for sync vs media/pdf
        $sidecar = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: $this->mtlsFiles,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );
        $syncOpts = $sidecar->buildTransportOptions(false, 'corr-opt-1');
        $pdfOpts = $sidecar->buildTransportOptions(true, 'corr-opt-2');
        $this->assertSame(RecurringSubscriptionUsageDunningAdapter::DEFAULT_SYNC_TIMEOUT_MS, $syncOpts['timeout_ms']);
        $this->assertSame(RecurringSubscriptionUsageDunningAdapter::DEFAULT_MEDIA_PDF_TIMEOUT_MS, $pdfOpts['timeout_ms']);

        // Obfuscated IPs, userinfo, invalid ports, private DNS resolution, IPv6 mapped private
        $extraBadUrls = [
            'https://2130706433/v1/sync',
            'https://0x7f000001/v1/sync',
            'https://0177.0.0.1/v1/sync',
            'https://user:pass@sidecar.meridian.internal/v1/sync',
            'https://sidecar.meridian.internal:99999/v1/sync',
            'https://100.64.0.1/v1/sync',
            'https://0.0.0.0/v1/sync',
            'https://224.0.0.1/v1/sync',
            'https://[::ffff:127.0.0.1]/v1/sync',
            'https://[fe80::1]/v1/sync',
            'https://[ff02::1]/v1/sync',
            'https://[::]/v1/sync',
        ];
        foreach ($extraBadUrls as $badUrl) {
            $rejected = false;
            try {
                $sidecar->validateEndpoint($badUrl);
            } catch (DomainException $e) {
                $rejected = true;
            }
            $this->assertTrue($rejected, 'Expected rejection for URL: ' . $badUrl);
        }

        // DNS resolving to private IP or empty fails closed
        $privateDnsAdapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: $this->mtlsFiles,
            dnsResolver: static fn (string $host): array => ['10.20.30.40']
        );
        try {
            $privateDnsAdapter->validateEndpoint();
            $this->fail('Expected private DNS IP to be rejected.');
        } catch (DomainException $e) {
            $this->assertSame(403, $e->getHttpStatus());
        }

        $emptyDnsAdapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: $this->mtlsFiles,
            dnsResolver: static fn (string $host): array => []
        );
        try {
            $emptyDnsAdapter->validateEndpoint();
            $this->fail('Expected empty DNS resolution to be rejected.');
        } catch (DomainException $e) {
            $this->assertGreaterThanOrEqual(400, $e->getHttpStatus());
        }

        // probeHealth when sidecar fails
        $failingProbe = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: $this->mtlsFiles,
            transport: static fn (): array => throw new \RuntimeException('connect failed'),
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );
        $failHealth = $failingProbe->probeHealth('corr-fail-health');
        $this->assertTrue($failHealth['degraded_fallback_used']);
        $this->assertNotNull($failingProbe->getCircuitBreaker());
    }

    public function testAdapterAdditionalValidationAndBinaryFrameEdgeCases(): void
    {
        // Empty endpoint in sidecar mode -> 422
        $noEndpoint = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: null,
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: $this->mtlsFiles
        );
        try {
            $noEndpoint->validateEndpoint();
            $this->fail('Expected DomainException for empty endpoint.');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Public IPv6 host + public IPv4 literal allowed when allowlisted
        $ipv6Adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://[2606:2800:220:1:248:1893:25c8:1946]/v1/sync',
            allowedHosts: ['2606:2800:220:1:248:1893:25c8:1946'],
            mtls: $this->mtlsFiles
        );
        $ipv6Adapter->validateEndpoint();

        // Missing allowedHosts fails closed
        $noAllow = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: [],
            mtls: $this->mtlsFiles,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );
        try {
            $noAllow->validateEndpoint();
            $this->fail('Expected DomainException when allowedHosts is empty.');
        } catch (DomainException $e) {
            $this->assertSame(403, $e->getHttpStatus());
        }

        // Open circuit short-circuits dispatch immediately without invoking transport
        $now = 1000.0;
        $breaker = new CircuitBreaker(1, 30.0, 15.0, static function () use (&$now): float {
            return $now;
        });
        $breaker->recordFailure();
        $calls = 0;
        $openAdapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            mtls: $this->mtlsFiles,
            circuitBreaker: $breaker,
            transport: static function () use (&$calls): array {
                $calls++;
                return ['status' => 200];
            },
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );
        $openRes = $openAdapter->dispatch(['tenant_id' => 't1'], 'corr-open');
        $this->assertTrue($openRes['degraded_fallback_used']);
        $this->assertSame(0, $calls);

        // Non-array transport return triggers degraded fallback
        $badTransport = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 0,
            mtls: $this->mtlsFiles,
            transport: static fn (): string => 'not-an-array',
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );
        $badRes = $badTransport->dispatch(['tenant_id' => 't1'], 'corr-bad-transport');
        $this->assertTrue($badRes['degraded_fallback_used']);
    }
}
