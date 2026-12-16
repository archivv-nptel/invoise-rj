<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\Automated\AutomatedBankFeedReconciliationAdapter;
use Core\Automated\DurableReconciliationQueue;
use Core\Automated\ExponentialJitterBackoff;
use Core\Automated\TargetCircuitBreakerRegistry;
use PHPUnit\Framework\TestCase;

final class AutomatedBankFeedReconciliationSlaBenchmarkTest extends TestCase
{
    public function testSustainedThroughputExceeds10000ScheduledTriggersPerMinute(): void
    {
        $queue = new DurableReconciliationQueue();
        $batchSize = 1000;
        $now = microtime(true);

        for ($i = 0; $i < $batchSize; $i++) {
            $queue->enqueue(
                tenantId: 'tenant-bench',
                idempotencyKey: 'bench-throughput-' . $i,
                target: 'einvoice-svc',
                payload: ['bank_account_id' => 'ACCT-01', 'seq' => $i],
                scheduledAt: $now - 0.001,
            );
        }

        $processed = 0;
        $startNs = hrtime(true);
        $queue->dispatchDue($now, $batchSize, static function () use (&$processed): void {
            $processed++;
        });
        $elapsedSeconds = max((hrtime(true) - $startNs) / 1_000_000_000.0, 0.000001);

        $triggersPerMinute = ($processed / $elapsedSeconds) * 60.0;

        self::assertSame($batchSize, $processed);
        self::assertGreaterThanOrEqual(
            10000.0,
            $triggersPerMinute,
            sprintf('Expected >= 10,000 triggers/min, measured %.2f/min.', $triggersPerMinute),
        );
    }

    public function testDispatchLagRemainsUnder1500Milliseconds(): void
    {
        $queue = new DurableReconciliationQueue();
        $scheduledAt = microtime(true);

        $queue->enqueue(
            tenantId: 'tenant-bench',
            idempotencyKey: 'bench-lag-001',
            target: 'einvoice-svc',
            payload: ['bank_account_id' => 'ACCT-01'],
            scheduledAt: $scheduledAt,
        );

        $dispatchedAt = null;
        $queue->dispatchDue(microtime(true), 100, static function () use (&$dispatchedAt): void {
            $dispatchedAt = microtime(true);
        });

        self::assertNotNull($dispatchedAt);
        $lagMs = ($dispatchedAt - $scheduledAt) * 1000.0;
        self::assertLessThan(
            1500.0,
            $lagMs,
            sprintf('Expected dispatch lag < 1500ms, measured %.2fms.', $lagMs),
        );
    }

    public function testZeroDuplicateSideEffectsUnderRetryAndDuplicateEnqueues(): void
    {
        $queue = new DurableReconciliationQueue();
        $now = 1765890000.0;
        $itemCount = 50;

        for ($i = 0; $i < $itemCount; $i++) {
            $key = 'bench-idem-' . $i;
            $queue->enqueue('tenant-bench', $key, 'einvoice-svc', ['seq' => $i], $now);
            $queue->enqueue('tenant-bench', $key, 'einvoice-svc', ['seq' => $i], $now);
        }

        $attemptsByKey = [];
        $committedByKey = [];

        $handler = static function (array $item) use (&$attemptsByKey, &$committedByKey): void {
            $key = (string) ($item['idempotency_key'] ?? $item['payload']['seq'] ?? '');
            $attemptsByKey[$key] = ($attemptsByKey[$key] ?? 0) + 1;

            if ($attemptsByKey[$key] === 1) {
                throw new \RuntimeException('Transient retryable network error');
            }

            $committedByKey[$key] = ($committedByKey[$key] ?? 0) + 1;
        };

        $queue->dispatchDue($now, 1000, $handler);
        $queue->dispatchDue($now + 120.0, 1000, $handler);
        $queue->dispatchDue($now + 240.0, 1000, $handler);

        self::assertCount($itemCount, $committedByKey);
        foreach ($committedByKey as $key => $commitCount) {
            self::assertSame(1, $commitCount, "Duplicate side effect detected for {$key}.");
        }
    }

    public function testDegradedSes2FallbackCompletesUnder500Milliseconds(): void
    {
        $adapter = new AutomatedBankFeedReconciliationAdapter(
            config: [
                'sidecar_endpoint' => 'https://bank-feed.meridian.example/v2/reconcile',
                'standalone_mode' => false,
                'mtls_enabled' => false,
            ],
            circuitBreakers: new TargetCircuitBreakerRegistry(1, 30),
            backoff: new ExponentialJitterBackoff(1, 10, 1),
            transport: static function (): never {
                throw new \RuntimeException('Simulated provider unavailable [SES-2]');
            },
        );
        $service = new \Core\Automated\AutomatedBankFeedReconciliationService(
            adapter: $adapter,
            flags: new \Core\Automated\FeatureFlags(['r20_f07_offline_fallback' => true]),
        );

        $startNs = hrtime(true);
        $result = $service->execute(
            'tenant-bench',
            'idem-bench-ses2-' . bin2hex(random_bytes(4)),
            [
                'bank_account_id' => 'ACCT-01',
                'currency' => 'USD',
                'target' => 'einvoice-svc',
                'transactions' => [[
                    'id' => 'TX-BENCH-1',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'reference' => 'INV-1001',
                    'booked_at' => '2026-12-15',
                ]],
                'invoices' => [[
                    'id' => 'INV-BENCH-1',
                    'invoice_number' => 'INV-1001',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'issued_at' => '2026-12-10',
                ]],
            ],
            ['r20:f07:execute', 'r20:f07:read'],
        );
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        self::assertIsArray($result);
        self::assertTrue((bool) ($result['degraded'] ?? false));
        self::assertLessThan(
            500.0,
            $elapsedMs,
            sprintf('Expected [SES-2] fallback < 500ms, measured %.2fms.', $elapsedMs),
        );
    }
}
