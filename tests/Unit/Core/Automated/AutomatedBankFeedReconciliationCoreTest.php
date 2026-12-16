<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Automated;

use Core\Automated\BankFeedReconciler;
use Core\Automated\ChecksumChain;
use Core\Automated\DurableReconciliationQueue;
use Core\Automated\ExponentialJitterBackoff;
use Core\Automated\TargetCircuitBreakerRegistry;
use Core\Automated\TelemetryRingBuffer;
use PHPUnit\Framework\TestCase;

final class AutomatedBankFeedReconciliationCoreTest extends TestCase
{
    public function testExponentialJitterBackoffComputesBoundedDeterministicDelays(): void
    {
        $backoff = new ExponentialJitterBackoff(baseDelayMs: 100, maxDelayMs: 500, maxAttempts: 5);

        $attempt1Zero = $backoff->computeDelayMs(1, 0.0);
        $attempt1Full = $backoff->computeDelayMs(1, 1.0);
        $attempt2Full = $backoff->computeDelayMs(2, 1.0);
        $attempt5Full = $backoff->computeDelayMs(5, 1.0);

        self::assertGreaterThanOrEqual(0, $attempt1Zero);
        self::assertLessThanOrEqual(100, $attempt1Full);
        self::assertGreaterThanOrEqual($attempt1Full, $attempt2Full);
        self::assertLessThanOrEqual(500, $attempt5Full);

        $schedule = $backoff->scheduleDelays(4, static fn (): float => 0.5);
        self::assertCount(4, $schedule);

        foreach ($schedule as $delayMs) {
            self::assertIsInt($delayMs);
            self::assertGreaterThanOrEqual(0, $delayMs);
            self::assertLessThanOrEqual(500, $delayMs);
        }
    }

    public function testTargetCircuitBreakerRegistryIsolatesTargets(): void
    {
        $registry = new TargetCircuitBreakerRegistry(
            defaultFailureThreshold: 3,
            defaultRecoveryTimeoutSeconds: 30,
        );

        self::assertNotNull($registry->forTarget('einvoice-svc'));
        self::assertNotNull($registry->forTarget('ledger-eu-svc'));
        self::assertTrue($registry->allowRequest('einvoice-svc'));
        self::assertTrue($registry->allowRequest('ledger-eu-svc'));

        $registry->recordFailure('einvoice-svc');
        $registry->recordFailure('einvoice-svc');
        $registry->recordFailure('einvoice-svc');

        self::assertFalse($registry->allowRequest('einvoice-svc'));
        self::assertTrue($registry->allowRequest('ledger-eu-svc'));

        $registry->recordSuccess('ledger-eu-svc');
        self::assertTrue($registry->allowRequest('ledger-eu-svc'));

        $snapshot = $registry->snapshot();
        self::assertIsArray($snapshot);
        self::assertArrayHasKey('einvoice-svc', $snapshot);
        self::assertArrayHasKey('ledger-eu-svc', $snapshot);
    }

    public function testDurableReconciliationQueueDeduplicatesByIdempotencyKeyAndRoutesFailuresToDlq(): void
    {
        $queue = new DurableReconciliationQueue();
        $now = 1765880000.0;

        $payload = [
            'bank_account_id' => 'ACCT-01',
            'currency' => 'USD',
            'target' => 'einvoice-svc',
        ];

        $first = $queue->enqueue('tenant-a', 'idem-dedup-001', 'einvoice-svc', $payload, $now - 5.0);
        $duplicate = $queue->enqueue('tenant-a', 'idem-dedup-001', 'einvoice-svc', $payload, $now - 5.0);
        $queue->enqueue('tenant-a', 'idem-future-001', 'einvoice-svc', $payload, $now + 3600.0);

        self::assertNotNull($first);
        self::assertNotNull($duplicate);

        $handledKeys = [];
        $queue->dispatchDue($now, 1000, static function (array $item) use (&$handledKeys): void {
            $handledKeys[] = $item['idempotency_key'] ?? $item['id'] ?? 'handled';
        });

        self::assertCount(1, $handledKeys);

        $queue->enqueue('tenant-a', 'idem-dlq-001', 'einvoice-svc', $payload, $now - 1.0);
        for ($attempt = 0; $attempt < 6; $attempt++) {
            $queue->dispatchDue($now + ($attempt * 60.0), 1000, static function (): never {
                throw new \RuntimeException('Downstream bank feed failure');
            });
        }

        $dlq = $queue->deadLetterQueue();
        self::assertIsArray($dlq);
        self::assertNotEmpty($dlq);

        $stats = $queue->stats();
        self::assertIsArray($stats);
        self::assertNotEmpty($stats);
    }

    public function testBankFeedReconcilerMatchesExactAndDateWindowTransactions(): void
    {
        $reconciler = new BankFeedReconciler();

        $transactions = [
            [
                'id' => 'TX-1',
                'amount_cents' => 10000,
                'currency' => 'USD',
                'reference' => 'INV-1001',
                'booked_at' => '2026-12-15',
            ],
            [
                'id' => 'TX-2',
                'amount_cents' => 25000,
                'currency' => 'USD',
                'reference' => 'WIRE-SETTLEMENT',
                'booked_at' => '2026-12-14',
            ],
            [
                'id' => 'TX-3',
                'amount_cents' => 99999,
                'currency' => 'EUR',
                'reference' => 'INV-9999',
                'booked_at' => '2026-12-15',
            ],
        ];

        $invoices = [
            [
                'id' => 'INV-ID-1',
                'invoice_number' => 'INV-1001',
                'amount_cents' => 10000,
                'currency' => 'USD',
                'issued_at' => '2026-12-10',
            ],
            [
                'id' => 'INV-ID-2',
                'invoice_number' => 'INV-1002',
                'amount_cents' => 25000,
                'currency' => 'USD',
                'issued_at' => '2026-12-11',
            ],
            [
                'id' => 'INV-ID-3',
                'invoice_number' => 'INV-1003',
                'amount_cents' => 25000,
                'currency' => 'USD',
                'issued_at' => '2026-11-01',
            ],
        ];

        $result = $reconciler->reconcile($transactions, $invoices, 5);

        self::assertIsArray($result);
        self::assertArrayHasKey('matched', $result);
        self::assertGreaterThanOrEqual(2, count($result['matched']));

        $unmatchedTransactions = $result['unmatched_transactions'] ?? [];
        self::assertCount(1, $unmatchedTransactions);
    }

    public function testChecksumChainDetectsPayloadTampering(): void
    {
        $chain = new ChecksumChain();

        $payload1 = ['record_id' => 'rec-1', 'status' => 'RECONCILED', 'amount_cents' => 10000];
        $checksum1 = $chain->compute(ChecksumChain::GENESIS, $payload1);

        $payload2 = ['record_id' => 'rec-1', 'status' => 'VERIFIED', 'amount_cents' => 10000];
        $checksum2 = $chain->compute($checksum1, $payload2);

        self::assertNotSame(ChecksumChain::GENESIS, $checksum1);
        self::assertNotSame($checksum1, $checksum2);

        $validEntries = [
            [
                'previous_checksum' => ChecksumChain::GENESIS,
                'payload' => $payload1,
                'checksum' => $checksum1,
            ],
            [
                'previous_checksum' => $checksum1,
                'payload' => $payload2,
                'checksum' => $checksum2,
            ],
        ];

        self::assertTrue($chain->verifyChain($validEntries));

        $tamperedEntries = $validEntries;
        $tamperedEntries[0]['payload']['amount_cents'] = 10001;

        self::assertFalse($chain->verifyChain($tamperedEntries));
    }

    public function testTelemetryRingBufferRetainsBoundedWindow(): void
    {
        $buffer = new TelemetryRingBuffer(3);

        $entries = [
            ['event' => 'probe', 'latency_ms' => 12],
            ['event' => 'execute', 'latency_ms' => 24],
            ['event' => 'dispatch', 'latency_ms' => 18],
            ['event' => 'transition', 'latency_ms' => 9],
        ];

        foreach ($entries as $entry) {
            $buffer->record((string) $entry['event'], (float) $entry['latency_ms'], false);
        }

        $snap = $buffer->snapshot();
        self::assertSame(3, $snap['count']);
        self::assertCount(3, $snap['recent']);
        $serialized = json_encode($snap['recent'], JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('"probe"', $serialized);
        self::assertStringContainsString('"transition"', $serialized);
    }
}
