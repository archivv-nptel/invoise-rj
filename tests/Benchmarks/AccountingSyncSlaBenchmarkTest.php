<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\Accounting\AbiLensRegistry;
use Core\Accounting\AccountingSyncXeroQuickbooksTallyAdapter;
use Core\Accounting\DomainException;
use Core\Accounting\IsolateScheduler;
use PHPUnit\Framework\TestCase;

final class AccountingSyncSlaBenchmarkTest extends TestCase
{
    public function testIsolateColdStartSlaUnder20msAcrossProviders(): void
    {
        $scheduler = new IsolateScheduler();
        $providers = ['xero', 'quickbooks', 'tally'];
        $latenciesMs = [];

        foreach ($providers as $index => $provider) {
            $start = hrtime(true);
            $isolate = $scheduler->acquire('tenant-bench-' . $index, $provider);
            $elapsedMs = (hrtime(true) - $start) / 1_000_000.0;

            $latenciesMs[] = $elapsedMs;
            $this->assertFalse($isolate['warm_hit']);
            $this->assertLessThan(20.0, $isolate['cold_start_ms'], 'Reported cold-start must be < 20ms.');
            $this->assertLessThan(20.0, $elapsedMs, 'Wall-clock isolate cold-start must be < 20ms.');
        }

        $this->assertLessThan(20.0, max($latenciesMs));
    }

    public function testCpuAndMemoryQuotaEnforcementCompletesWithin5ms(): void
    {
        $scheduler = new IsolateScheduler(5.0, 16777216, 20.0, 16);
        $isolate = $scheduler->acquire('tenant-quota-bench', 'xero');

        $startCpu = hrtime(true);
        $cpuResult = $scheduler->runLifecycle(
            $isolate,
            ['simulate_cpu_ms' => 9.0],
            static fn (array $doc): array => $doc
        );
        $cpuElapsedMs = (hrtime(true) - $startCpu) / 1_000_000.0;

        $this->assertFalse($cpuResult['ok']);
        $this->assertSame('CPU_QUOTA_EXCEEDED', $cpuResult['fault_code']);
        $this->assertLessThan(5.0, $cpuElapsedMs, 'CPU hard quota enforcement must complete within 5ms.');

        $startMem = hrtime(true);
        $memResult = $scheduler->runLifecycle(
            $isolate,
            ['simulate_memory_bytes' => 33554432],
            static fn (array $doc): array => $doc
        );
        $memElapsedMs = (hrtime(true) - $startMem) / 1_000_000.0;

        $this->assertFalse($memResult['ok']);
        $this->assertSame('MEMORY_QUOTA_EXCEEDED', $memResult['fault_code']);
        $this->assertLessThan(5.0, $memElapsedMs, 'Memory hard quota enforcement must complete within 5ms.');
    }

    public function testAbiLensTransformAndCircuitBreakerFallbackUnder500ms(): void
    {
        $registry = new AbiLensRegistry();
        $adapter = new AccountingSyncXeroQuickbooksTallyAdapter([
            'standalone_mode' => true,
            'sidecar' => [
                'circuit_breaker' => [
                    'failure_threshold' => 2,
                    'open_seconds' => 30,
                ],
            ],
        ]);

        $start = hrtime(true);
        for ($i = 0; $i < 25; $i++) {
            $translated = $registry->transform('xero', [
                'invoice_number' => 'INV-BENCH-' . $i,
                'currency' => 'USD',
                'customer_name' => 'Acme Corp',
                'lines' => [
                    [
                        'description' => 'SaaS Plan',
                        'account_code' => '200',
                        'quantity' => 1,
                        'unit_amount' => 1250.00 + $i,
                        'tax_rate' => 10.0,
                    ],
                ],
            ]);
            $this->assertSame('xero.v2', $translated['lens_version']);

            $dispatch = $adapter->dispatch('xero', $translated, 'corr-bench-' . $i);
            $this->assertSame('xero', $dispatch['provider']);
        }

        // Trip circuit breaker and verify fast-fail fallback is deterministic and <500ms.
        $adapter->recordFailure();
        $adapter->recordFailure();
        $this->assertTrue($adapter->isCircuitOpen());

        $circuitTripped = false;
        try {
            $adapter->dispatch('xero', ['invoice_number' => 'INV-FALLBACK'], 'corr-fallback');
        } catch (DomainException $e) {
            $circuitTripped = $e->errorCode() === 'SIDECAR_CIRCUIT_OPEN';
        }
        $elapsedMs = (hrtime(true) - $start) / 1_000_000.0;

        $this->assertTrue($circuitTripped, 'Open circuit must fail fast with SIDECAR_CIRCUIT_OPEN.');
        $this->assertLessThan(500.0, $elapsedMs, 'Transform + circuit-breaker fallback must complete well under 500ms.');
    }
}
