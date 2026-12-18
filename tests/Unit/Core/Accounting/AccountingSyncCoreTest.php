<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Accounting;

use Core\Accounting\AbiLensRegistry;
use Core\Accounting\AccountingSyncXeroQuickbooksTallyAdapter;
use Core\Accounting\AccountingSyncXeroQuickbooksTallySchema;
use Core\Accounting\ChecksumChain;
use Core\Accounting\DomainException;
use Core\Accounting\IsolateScheduler;
use PHPUnit\Framework\TestCase;

final class AccountingSyncCoreTest extends TestCase
{
    public function testIsolateColdStartUnder20msAndWarmReuse(): void
    {
        $scheduler = new IsolateScheduler();

        $cold = $scheduler->acquire('tenant-alpha', 'xero');
        $this->assertFalse($cold['warm_hit']);
        $this->assertLessThan(20.0, $cold['cold_start_ms']);
        $this->assertSame('wasm-microvm', $cold['runtime']);

        $warm = $scheduler->acquire('tenant-alpha', 'xero');
        $this->assertTrue($warm['warm_hit']);
        $this->assertSame($cold['isolate_id'], $warm['isolate_id']);
        $this->assertSame(2, $warm['executions']);
    }

    public function testIsolateRejectsDisallowedCapability(): void
    {
        $scheduler = new IsolateScheduler();

        $this->expectException(DomainException::class);
        $this->expectExceptionMessage('not permitted');

        $scheduler->acquire('tenant-alpha', 'xero', ['host:exec:shell']);
    }

    public function testIsolateEnforcesCpuAndMemoryHardQuotas(): void
    {
        $scheduler = new IsolateScheduler(5.0, 16777216, 20.0, 16);
        $isolate = $scheduler->acquire('tenant-alpha', 'xero');

        $cpuResult = $scheduler->runLifecycle(
            $isolate,
            ['simulate_cpu_ms' => 7.5],
            static fn (array $doc): array => $doc
        );

        $this->assertFalse($cpuResult['ok']);
        $this->assertTrue($cpuResult['contained']);
        $this->assertTrue($cpuResult['host_process_intact']);
        $this->assertSame('CPU_QUOTA_EXCEEDED', $cpuResult['fault_code']);
        $this->assertContains('teardown', $cpuResult['hooks_executed']);

        $memResult = $scheduler->runLifecycle(
            $isolate,
            ['simulate_memory_bytes' => 33554432],
            static fn (array $doc): array => $doc
        );

        $this->assertFalse($memResult['ok']);
        $this->assertTrue($memResult['contained']);
        $this->assertTrue($memResult['host_process_intact']);
        $this->assertSame('MEMORY_QUOTA_EXCEEDED', $memResult['fault_code']);
        $this->assertContains('teardown', $memResult['hooks_executed']);
    }

    public function testIsolateContainsCrashWithoutHostProcessPropagation(): void
    {
        $scheduler = new IsolateScheduler();
        $isolate = $scheduler->acquire('tenant-alpha', 'quickbooks');
        $teardownRan = false;

        $result = $scheduler->runLifecycle(
            $isolate,
            ['invoice_number' => 'INV-CRASH-1'],
            static function (array $doc): array {
                throw new \RuntimeException('Fatal WASM guest panic: out of bounds.');
            },
            null,
            null,
            static function () use (&$teardownRan): void {
                $teardownRan = true;
            }
        );

        $this->assertFalse($result['ok']);
        $this->assertTrue($result['contained']);
        $this->assertTrue($result['host_process_intact']);
        $this->assertSame('ISOLATE_FAULT_CONTAINED', $result['fault_code']);
        $this->assertTrue($teardownRan);
        $this->assertSame(['init', 'transform', 'teardown'], $result['hooks_executed']);
    }

    public function testAbiLensesTranslateXeroQuickbooksAndTallyPayloads(): void
    {
        $registry = new AbiLensRegistry();
        $canonical = [
            'invoice_number' => 'INV-2026-008',
            'issue_date' => '2026-12-18',
            'due_date' => '2027-01-17',
            'currency' => 'USD',
            'customer_name' => 'Acme Logistics Ltd',
            'lines' => [
                [
                    'description' => 'Cloud Invoicing Subscription',
                    'account_code' => '200',
                    'quantity' => 2,
                    'unit_amount' => 150.0,
                    'tax_rate' => 10.0,
                ],
            ],
        ];

        $xero = $registry->transform('xero', $canonical);
        $this->assertSame('xero.v2', $xero['lens_version']);
        $this->assertSame(330.0, $xero['canonical_total']);
        $this->assertSame('ACCREC', $xero['mapped_payload']['Type']);
        $this->assertSame('INV-2026-008', $xero['mapped_payload']['InvoiceNumber']);

        $qbo = $registry->transform('quickbooks', $canonical);
        $this->assertSame('quickbooks.v3', $qbo['lens_version']);
        $this->assertSame(330.0, $qbo['canonical_total']);
        $this->assertSame('INV-2026-008', $qbo['mapped_payload']['DocNumber']);
        $this->assertSame('USD', $qbo['mapped_payload']['CurrencyRef']['value']);

        $tally = $registry->transform('tally', $canonical);
        $this->assertSame('tally.xml.v1', $tally['lens_version']);
        $this->assertSame(330.0, $tally['canonical_total']);
        $xmlString = (string) $tally['mapped_payload']['xml_payload'];
        $parsedXml = simplexml_load_string($xmlString);
        $this->assertNotFalse($parsedXml);
        $this->assertStringContainsString('<VOUCHERNUMBER>INV-2026-008</VOUCHERNUMBER>', $xmlString);
    }

    public function testChecksumChainDetectsTampering(): void
    {
        $payload1 = ['provider' => 'xero', 'amount' => 100.0];
        $hash1 = ChecksumChain::compute(
            ChecksumChain::GENESIS_HASH,
            'tenant-a',
            'r20f08_state1',
            AccountingSyncXeroQuickbooksTallySchema::STATE_DEGRADED_FALLBACK,
            $payload1
        );

        $payload2 = ['provider' => 'xero', 'amount' => 100.0, 'retry' => 1];
        $hash2 = ChecksumChain::compute(
            $hash1,
            'tenant-a',
            'r20f08_state1',
            AccountingSyncXeroQuickbooksTallySchema::STATE_SYNCED,
            $payload2
        );

        $this->assertSame(64, strlen($hash1));
        $this->assertSame(64, strlen($hash2));
        $this->assertNotSame($hash1, $hash2);

        $valid = ChecksumChain::verifyChain([
            [
                'checksum' => $hash1,
                'previous_checksum' => ChecksumChain::GENESIS_HASH,
                'tenant_id' => 'tenant-a',
                'state_id' => 'r20f08_state1',
                'status' => AccountingSyncXeroQuickbooksTallySchema::STATE_DEGRADED_FALLBACK,
                'payload' => $payload1,
            ],
            [
                'checksum' => $hash2,
                'previous_checksum' => $hash1,
                'tenant_id' => 'tenant-a',
                'state_id' => 'r20f08_state1',
                'status' => AccountingSyncXeroQuickbooksTallySchema::STATE_SYNCED,
                'payload' => $payload2,
            ],
        ]);
        $this->assertTrue($valid);

        $tampered = ChecksumChain::verify(
            $hash2,
            $hash1,
            'tenant-a',
            'r20f08_state1',
            AccountingSyncXeroQuickbooksTallySchema::STATE_SYNCED,
            ['provider' => 'xero', 'amount' => 999.0, 'retry' => 1]
        );
        $this->assertFalse($tampered);
    }

    public function testAdapterSsrfBlockingCrlfSanitizationMtlsAndCircuitBreaker(): void
    {
        $adapter = new AccountingSyncXeroQuickbooksTallyAdapter([
            'standalone_mode' => true,
            'sidecar' => [
                'service_name' => 'einvoice-svc',
                'circuit_breaker' => ['failure_threshold' => 2, 'open_seconds' => 30],
            ],
        ]);

        $this->assertTrue($adapter->isStandalone());
        $mtls = $adapter->mtlsConfiguration();
        $this->assertSame('einvoice-svc', $mtls['service_name']);
        $this->assertTrue($mtls['mtls_enabled']);

        $blockedUrls = [
            'https://127.0.0.1/dispatch',
            'https://localhost/dispatch',
            'https://10.0.0.5/dispatch',
            'https://172.16.10.2/dispatch',
            'https://192.168.1.20/dispatch',
            'https://169.254.169.254/latest/meta-data/',
            'file:///etc/passwd',
            'http://einvoice-svc.meridian.example/v1/dispatch',
        ];

        foreach ($blockedUrls as $blockedUrl) {
            $threw = false;
            try {
                $adapter->validateEndpointUrl($blockedUrl);
            } catch (DomainException $e) {
                $threw = true;
                $this->assertContains($e->errorCode(), ['SSRF_BLOCKED', 'INSECURE_SCHEME_BLOCKED']);
            }
            $this->assertTrue($threw, sprintf('Expected SSRF/scheme block for URL: %s', $blockedUrl));
        }

        $sanitized = $adapter->sanitizeCorrelationId("corr-123\r\nX-Injected: evil\n");
        $this->assertStringNotContainsString("\r", $sanitized);
        $this->assertStringNotContainsString("\n", $sanitized);
        $this->assertSame('corr-123X-Injected: evil', $sanitized);

        $receipt = $adapter->dispatch('xero', ['InvoiceNumber' => 'INV-1'], "req-1\r\n");
        $this->assertSame('standalone', $receipt['mode']);
        $this->assertSame('req-1', $receipt['correlation_id']);
        $this->assertTrue($receipt['mtls_enforced']);

        for ($i = 0; $i < 2; $i++) {
            try {
                $adapter->dispatch('xero', ['InvoiceNumber' => 'INV-2'], 'req-fail', ['simulate_sidecar_failure' => true]);
            } catch (DomainException) {
                // Expected failure to trip circuit breaker.
            }
        }
        $this->assertTrue($adapter->isCircuitOpen());
    }
}
