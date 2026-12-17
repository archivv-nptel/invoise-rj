<?php

declare(strict_types=1);

namespace Tests\Unit\Core\MultiCurrency;

use Core\MultiCurrency\CircuitBreaker;
use Core\MultiCurrency\DomainException;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstAdapter;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class MultiCurrencyTaxAdapterTest extends TestCase
{
    /** @var list<string> */
    private array $tempFiles = [];

    protected function tearDown(): void
    {
        foreach ($this->tempFiles as $path) {
            if (is_file($path)) {
                @unlink($path);
            }
        }
        $this->tempFiles = [];
        parent::tearDown();
    }

    private function createTempPemFile(string $prefix, string $content = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        self::assertIsString($path);
        file_put_contents($path, $content);
        $this->tempFiles[] = $path;

        return $path;
    }

    public function testInvalidModeThrowsDomainException(): void
    {
        try {
            new MultiCurrencyAutomatedTaxGstAdapter(['mode' => 'unsupported_mode']);
            self::fail('Expected DomainException for invalid sidecar mode.');
        } catch (DomainException $e) {
            self::assertSame('INVALID_SIDECAR_MODE', $e->getErrorCode());
            self::assertSame(422, $e->getHttpStatus());
        }
    }

    public function testStandaloneL1ModeDispatchHealthAndBidiStream(): void
    {
        $adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_STANDALONE_L1,
        ]);

        self::assertSame(MultiCurrencyAutomatedTaxGstAdapter::MODE_STANDALONE_L1, $adapter->getMode());

        $dispatch = $adapter->dispatch(['invoice_id' => 'inv-100'], 'corr-l1-001');
        self::assertSame('STANDALONE_L1', $dispatch['status']);
        self::assertFalse($dispatch['dispatched']);
        self::assertFalse($dispatch['degraded_fallback_used']);
        self::assertNull($dispatch['error_envelope']);
        self::assertSame('CLOSED', $dispatch['circuit_state']);

        $health = $adapter->probeHealth('corr-l1-002');
        self::assertTrue($health['healthy']);
        self::assertSame(MultiCurrencyAutomatedTaxGstAdapter::MODE_STANDALONE_L1, $health['mode']);
        self::assertNull($health['error_envelope']);

        $batches = [
            ['items' => [['id' => 1], ['id' => 2]]],
            ['items' => [['id' => 3]]],
        ];
        $frames = iterator_to_array($adapter->dispatchBidiStream($batches, 'corr-l1-003'));
        self::assertCount(2, $frames);
        self::assertSame(1, $frames[0]['sequence']);
        self::assertTrue($frames[0]['ack']);
        self::assertSame('STANDALONE_L1_ACK', $frames[0]['status']);
        self::assertSame(2, $frames[0]['item_count']);
        self::assertFalse($frames[0]['degraded_fallback_used']);
        self::assertSame(2, $frames[1]['sequence']);
        self::assertSame(1, $frames[1]['item_count']);
    }

    public function testDegradedModeReturnsDeterministicFallback(): void
    {
        $adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_DEGRADED,
        ]);

        $dispatch = $adapter->dispatch(['invoice_id' => 'inv-deg-1'], 'corr-deg-001');
        self::assertSame('DEGRADED_FALLBACK', $dispatch['status']);
        self::assertFalse($dispatch['dispatched']);
        self::assertTrue($dispatch['degraded_fallback_used']);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $dispatch['error_envelope']['code']);
        self::assertTrue($dispatch['error_envelope']['retryable']);
        self::assertTrue($dispatch['error_envelope']['degraded_fallback_used']);
        self::assertSame('corr-deg-001', $dispatch['error_envelope']['correlation_id']);

        $health = $adapter->probeHealth('corr-deg-002');
        self::assertFalse($health['healthy']);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $health['error_envelope']['code']);

        $frames = iterator_to_array($adapter->dispatchBidiStream([['items' => [['id' => 1]]]], 'corr-deg-003'));
        self::assertCount(1, $frames);
        self::assertSame('DEGRADED_FALLBACK_ACK', $frames[0]['status']);
        self::assertTrue($frames[0]['degraded_fallback_used']);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $frames[0]['error_envelope']['code']);
    }

    public function testBuildTransportOptionsTimeoutsAndHardening(): void
    {
        $cert = $this->createTempPemFile('r20_cert_');
        $key = $this->createTempPemFile('r20_key_');
        $ca = $this->createTempPemFile('r20_ca_');

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => 'https://einvoice.meridian.example',
            'require_mtls' => true,
            'cert_path' => $cert,
            'key_path' => $key,
            'ca_path' => $ca,
        ]);

        $syncOptions = $adapter->buildTransportOptions(false, 'corr-opt-1', ['X-Custom' => 'yes'], ['a' => 1]);
        self::assertFalse($syncOptions['allow_redirects']);
        self::assertFalse($syncOptions['http_errors']);
        self::assertSame(1.5, $syncOptions['connect_timeout']);
        self::assertSame(5.0, $syncOptions['timeout']);
        self::assertSame($ca, $syncOptions['verify']);
        self::assertSame($cert, $syncOptions['cert']);
        self::assertSame($key, $syncOptions['ssl_key']);
        self::assertSame(['a' => 1], $syncOptions['json']);
        self::assertSame('corr-opt-1', $syncOptions['headers']['X-Correlation-Id']);
        self::assertSame('yes', $syncOptions['headers']['X-Custom']);

        $mediaOptions = $adapter->buildTransportOptions(true, 'corr-opt-2');
        self::assertSame(1.5, $mediaOptions['connect_timeout']);
        self::assertSame(30.0, $mediaOptions['timeout']);
        self::assertFalse($mediaOptions['allow_redirects']);
        self::assertArrayNotHasKey('json', $mediaOptions);
    }

    public function testRetriesThreeTimesWithJitterOn429And5xxThenSucceeds(): void
    {
        $attempts = 0;
        $sleeps = [];
        $statuses = [429, 502, 503, 200];

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter(
            [
                'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
                'endpoint' => 'https://einvoice.meridian.example',
                'allowed_hosts' => ['einvoice.meridian.example'],
            ],
            null,
            static function (string $method, string $url, array $options) use (&$attempts, $statuses): array {
                $status = $statuses[$attempts] ?? 500;
                $attempts++;

                return [
                    'status' => $status,
                    'body' => json_encode(['ok' => $status === 200, 'attempt' => $attempts]),
                ];
            },
            static function (int $microseconds) use (&$sleeps): void {
                $sleeps[] = $microseconds;
            }
        );

        $result = $adapter->dispatch(['batch' => 'retry-test'], 'corr-retry-1');

        self::assertSame('DISPATCHED', $result['status']);
        self::assertTrue($result['dispatched']);
        self::assertFalse($result['degraded_fallback_used']);
        self::assertSame(200, $result['http_status']);
        self::assertSame(4, $result['attempts']);
        self::assertSame(4, $attempts);
        self::assertCount(3, $sleeps);
        foreach ($sleeps as $sleepUs) {
            self::assertGreaterThanOrEqual(50000, $sleepUs);
            self::assertLessThanOrEqual(500000, $sleepUs);
        }
    }

    public function testNonRetryable400FailsImmediatelyWithoutRetry(): void
    {
        $attempts = 0;
        $sleeps = [];

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter(
            [
                'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
                'endpoint' => 'https://einvoice.meridian.example',
            ],
            null,
            static function () use (&$attempts): array {
                $attempts++;

                return [
                    'status' => 400,
                    'body' => ['error' => 'bad_request'],
                ];
            },
            static function (int $microseconds) use (&$sleeps): void {
                $sleeps[] = $microseconds;
            }
        );

        $result = $adapter->dispatch(['batch' => 'bad'], 'corr-400-1');

        self::assertSame('DEGRADED_FALLBACK', $result['status']);
        self::assertFalse($result['dispatched']);
        self::assertTrue($result['degraded_fallback_used']);
        self::assertSame(400, $result['http_status']);
        self::assertSame(1, $result['attempts']);
        self::assertSame(1, $attempts);
        self::assertCount(0, $sleeps);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $result['error_envelope']['code']);
        self::assertFalse($result['error_envelope']['retryable']);
    }

    public function testTransportExceptionRetriesAndDegrades(): void
    {
        $attempts = 0;
        $sleeps = [];

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter(
            [
                'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
                'endpoint' => 'https://einvoice.meridian.example',
            ],
            null,
            static function () use (&$attempts): array {
                $attempts++;
                throw new \RuntimeException('Connection reset by peer');
            },
            static function (int $microseconds) use (&$sleeps): void {
                $sleeps[] = $microseconds;
            }
        );

        $result = $adapter->dispatch(['batch' => 'net-err'], 'corr-exc-1');

        self::assertSame('DEGRADED_FALLBACK', $result['status']);
        self::assertFalse($result['dispatched']);
        self::assertTrue($result['degraded_fallback_used']);
        self::assertSame(4, $attempts);
        self::assertCount(3, $sleeps);
        self::assertSame(1, $adapter->getCircuitBreaker()->getFailureCount());
    }

    public function testCircuitBreakerOpensAtFiveFailuresShortCircuitsProbesAt15sAndRecoversAt30s(): void
    {
        $now = 1000.0;
        $clock = static function () use (&$now): float {
            return $now;
        };
        $cb = new CircuitBreaker(5, 30.0, 15.0, $clock);

        $transportCalls = [];
        $shouldSucceed = false;

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter(
            [
                'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
                'endpoint' => 'https://einvoice.meridian.example',
                'max_retries' => 0,
            ],
            $cb,
            static function (string $method, string $url) use (&$transportCalls, &$shouldSucceed): array {
                $transportCalls[] = [$method, $url];
                if ($shouldSucceed) {
                    return ['status' => 200, 'body' => ['status' => 'ok']];
                }

                return ['status' => 503, 'body' => ['status' => 'unavailable']];
            },
            static function (int $us): void {
            }
        );

        for ($i = 1; $i <= 5; $i++) {
            $res = $adapter->dispatch(['n' => $i], 'corr-cb-' . $i);
            self::assertSame('DEGRADED_FALLBACK', $res['status']);
        }

        self::assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());
        self::assertCount(5, $transportCalls);

        // Short-circuit while OPEN (< 15s elapsed) in < 50ms without calling transport
        $now += 5.0;
        $start = microtime(true);
        $shortCircuit = $adapter->dispatch(['n' => 6], 'corr-cb-short');
        $elapsedMs = (microtime(true) - $start) * 1000.0;

        self::assertLessThan(50.0, $elapsedMs);
        self::assertSame('DEGRADED_FALLBACK', $shortCircuit['status']);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $shortCircuit['error_envelope']['code']);
        self::assertSame(CircuitBreaker::STATE_OPEN, $shortCircuit['circuit_state']);
        self::assertCount(5, $transportCalls);

        // Advance to 15.1s after open -> triggers /healthz probe (still failing)
        $now += 10.1;
        $probeFail = $adapter->dispatch(['n' => 7], 'corr-cb-probe-fail');
        self::assertSame('DEGRADED_FALLBACK', $probeFail['status']);
        self::assertCount(6, $transportCalls);
        self::assertSame('GET', $transportCalls[5][0]);
        self::assertStringEndsWith('/healthz', $transportCalls[5][1]);
        self::assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());

        // Advance past 30s open timeout -> HALF_OPEN -> succeeds -> CLOSED
        $now += 31.0;
        self::assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
        $shouldSucceed = true;

        $recovered = $adapter->dispatch(['n' => 8], 'corr-cb-recover');
        self::assertSame('DISPATCHED', $recovered['status']);
        self::assertTrue($recovered['dispatched']);
        self::assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());
        self::assertSame(0, $cb->getFailureCount());
    }

    public function testBidiStreamSidecarSuccessAndMidStreamDegradedFallback(): void
    {
        $callCount = 0;
        $capturedHeaders = [];

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter(
            [
                'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
                'endpoint' => 'https://einvoice.meridian.example',
            ],
            null,
            static function (string $method, string $url, array $options) use (&$callCount, &$capturedHeaders): array {
                $callCount++;
                $capturedHeaders[] = $options['headers'] ?? [];
                if ($callCount === 1) {
                    return ['status' => 200, 'body' => ['ack_id' => 'seq-1']];
                }

                return ['status' => 503, 'body' => ['error' => 'overloaded']];
            },
            static function (int $us): void {
            }
        );

        $batches = [
            ['items' => [['id' => 1]]],
            ['items' => [['id' => 2]]],
            ['items' => [['id' => 3]]],
        ];

        $frames = iterator_to_array($adapter->dispatchBidiStream($batches, 'corr-bidi-1'));

        self::assertCount(3, $frames);
        self::assertSame('SIDECAR_STREAM_ACK', $frames[0]['status']);
        self::assertFalse($frames[0]['degraded_fallback_used']);
        self::assertSame(['ack_id' => 'seq-1'], $frames[0]['result']);
        self::assertSame('einvoice-svc.v1.MultiCurrencyTax/BidiBatchStream', $capturedHeaders[0]['X-Grpc-Contract']);
        self::assertSame('1', $capturedHeaders[0]['X-Stream-Sequence']);

        // Second chunk fails -> degrades; third chunk short-circuits without calling transport
        self::assertSame('DEGRADED_FALLBACK_ACK', $frames[1]['status']);
        self::assertTrue($frames[1]['degraded_fallback_used']);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $frames[1]['error_envelope']['code']);

        self::assertSame('DEGRADED_FALLBACK_ACK', $frames[2]['status']);
        self::assertTrue($frames[2]['degraded_fallback_used']);
        self::assertSame(2, $callCount);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function blockedEndpointsProvider(): array
    {
        return [
            'empty' => [''],
            'non_https_http' => ['http://einvoice.meridian.example'],
            'file_scheme' => ['file:///etc/passwd'],
            'aws_metadata_ip' => ['https://169.254.169.254/latest/meta-data/'],
            'loopback_ipv4' => ['https://127.0.0.1/v1'],
            'private_rfc1918_10' => ['https://10.0.0.5/v1'],
            'private_rfc1918_172' => ['https://172.16.0.10/v1'],
            'private_rfc1918_192' => ['https://192.168.1.5/v1'],
            'benchmark_198_18' => ['https://198.18.0.1/v1'],
            'multicast_224' => ['https://224.0.0.1/v1'],
            'hex_obfuscated_loopback' => ['https://0x7f000001/v1'],
            'decimal_obfuscated_loopback' => ['https://2130706433/v1'],
            'octal_obfuscated_loopback' => ['https://0177.0.0.1/v1'],
            'ipv6_loopback' => ['https://[::1]/v1'],
            'ipv6_ula_fc00' => ['https://[fc00::1]/v1'],
            'ipv6_link_local_fe80' => ['https://[fe80::1]/v1'],
            'ipv6_mapped_v4' => ['https://[::ffff:127.0.0.1]/v1'],
            'localhost_name' => ['https://localhost/v1'],
            'gcp_metadata_host' => ['https://metadata.google.internal/v1'],
            'k8s_cluster_local' => ['https://einvoice.default.svc.cluster.local/v1'],
            'single_label_host' => ['https://einvoice/v1'],
            'embedded_credentials' => ['https://admin:secret@einvoice.meridian.example/v1'],
            'crlf_injection' => ["https://einvoice.meridian.example/v1\r\nX-Injected: true"],
        ];
    }

    #[DataProvider('blockedEndpointsProvider')]
    public function testSsrfBoundaryRejectsForbiddenEndpoints(string $url): void
    {
        $adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => $url,
        ]);

        $this->expectException(DomainException::class);
        $adapter->validateEndpoint($url);
    }

    public function testAllowedHostsExactAndWildcardRules(): void
    {
        $adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'allowed_hosts' => ['einvoice.meridian.example', '*.tax.meridian.example'],
        ]);

        $adapter->validateEndpoint('https://einvoice.meridian.example/v1');
        $adapter->validateEndpoint('https://eu-west.tax.meridian.example/v1');

        try {
            $adapter->validateEndpoint('https://evil.attacker.example/v1');
            self::fail('Expected SIDECAR_HOST_NOT_ALLOWED exception.');
        } catch (DomainException $e) {
            self::assertSame('SIDECAR_HOST_NOT_ALLOWED', $e->getErrorCode());
            self::assertSame(422, $e->getHttpStatus());
        }
    }

    public function testMtlsConfigValidationEnforcesRequiredPathsTraversalAndReadability(): void
    {
        // Empty paths rejected when require_mtls = true
        $missingAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => 'https://einvoice.meridian.example',
            'require_mtls' => true,
        ]);

        try {
            $missingAdapter->validateMtlsConfig();
            self::fail('Expected INVALID_MTLS_CONFIG when require_mtls is true and paths are empty.');
        } catch (DomainException $e) {
            self::assertSame('INVALID_MTLS_CONFIG', $e->getErrorCode());
        }

        // Traversal rejected even when require_mtls = false
        $traversalAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => 'https://einvoice.meridian.example',
            'require_mtls' => false,
            'cert_path' => sys_get_temp_dir() . DIRECTORY_SEPARATOR . '..' . DIRECTORY_SEPARATOR . 'secret.pem',
        ]);

        try {
            $traversalAdapter->validateMtlsConfig();
            self::fail('Expected INVALID_MTLS_PATH for traversal segment.');
        } catch (DomainException $e) {
            self::assertSame('INVALID_MTLS_PATH', $e->getErrorCode());
        }

        // Unreadable/non-existent path rejected
        $nonexistentAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => 'https://einvoice.meridian.example',
            'require_mtls' => false,
            'cert_path' => sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'nonexistent_r20_f02_cert.pem',
        ]);

        try {
            $nonexistentAdapter->validateMtlsConfig();
            self::fail('Expected UNREADABLE_MTLS_FILE for missing file.');
        } catch (DomainException $e) {
            self::assertSame('UNREADABLE_MTLS_FILE', $e->getErrorCode());
        }

        // Valid temp PEM files pass validation
        $cert = $this->createTempPemFile('r20_valid_cert_');
        $key = $this->createTempPemFile('r20_valid_key_');
        $ca = $this->createTempPemFile('r20_valid_ca_');

        $validAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => 'https://einvoice.meridian.example',
            'require_mtls' => true,
            'mtls_cert_path' => $cert,
            'mtls_key_path' => $key,
            'mtls_ca_path' => $ca,
        ]);

        $validAdapter->validateMtlsConfig();
        self::assertTrue(true);
    }

    public function testInvalidCorrelationIdRejected(): void
    {
        $adapter = new MultiCurrencyAutomatedTaxGstAdapter();

        foreach (['', str_repeat('a', 65), "corr\r\nid"] as $badId) {
            try {
                $adapter->dispatch(['x' => 1], $badId);
                self::fail('Expected INVALID_CORRELATION_ID for bad correlation id.');
            } catch (DomainException $e) {
                self::assertSame('INVALID_CORRELATION_ID', $e->getErrorCode());
                self::assertSame(400, $e->getHttpStatus());
            }
        }
    }

    public function testGuzzleHttpClientFallbackWhenNoCustomTransportProvided(): void
    {
        $mockClient = $this->createMock(ClientInterface::class);
        $mockClient->expects(self::once())
            ->method('request')
            ->with(
                'POST',
                'https://einvoice.meridian.example/v1/multi-currency-tax/dispatch',
                self::callback(static fn (array $opts): bool => $opts['allow_redirects'] === false && $opts['connect_timeout'] === 1.5)
            )
            ->willReturn(new Response(200, ['Content-Type' => 'application/json'], '{"accepted":true}'));

        $adapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_MTLS_SIDECAR,
            'endpoint' => 'https://einvoice.meridian.example',
            'http_client' => $mockClient,
        ]);

        $res = $adapter->dispatch(['invoice_id' => 'inv-guzzle'], 'corr-guzzle-1');
        self::assertSame('DISPATCHED', $res['status']);
        self::assertTrue($res['dispatched']);
        self::assertSame(['accepted' => true], $res['sidecar_response']);
    }
}
