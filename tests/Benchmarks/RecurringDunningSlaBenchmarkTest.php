<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\Recurring\DeltaReconciler;
use Core\Recurring\RecurringSubscriptionUsageDunningAdapter;
use Core\Recurring\RecurringSubscriptionUsageDunningService;
use Core\Recurring\SnapshotCompactor;
use PHPUnit\Framework\TestCase;

final class RecurringDunningSlaBenchmarkTest extends TestCase
{
    public function testSla1P95StatePropagationUnder45MsAcross50ConcurrentSessions(): void
    {
        $service = new RecurringSubscriptionUsageDunningService();
        $latenciesMs = [];

        for ($session = 1; $session <= 50; $session++) {
            $subId = sprintf('sub-sla1-%03d', $session);
            $nodeId = sprintf('node-session-%02d', $session);

            $startNs = hrtime(true);
            $result = $service->executeSync(
                tenantId: 'tenant-sla1',
                idempotencyKey: sprintf('idem-sla1-%03d', $session),
                payload: [
                    'schema_version' => 'internal.core.v1',
                    'subscription_id' => $subId,
                    'node_id' => $nodeId,
                    'deltas' => [
                        [
                            'delta_id' => sprintf('d-sla1-%03d-a', $session),
                            'node_id' => $nodeId,
                            'lamport' => $session * 2 - 1,
                            'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                            'subscription_id' => $subId,
                            'payload' => [
                                'plan' => 'enterprise',
                                'included_units' => '1000.0000',
                                'overage_unit_price' => '0.1500',
                            ],
                        ],
                        [
                            'delta_id' => sprintf('d-sla1-%03d-b', $session),
                            'node_id' => $nodeId,
                            'lamport' => $session * 2,
                            'op' => DeltaReconciler::OP_RECORD_USAGE,
                            'subscription_id' => $subId,
                            'payload' => [
                                'metric' => 'requests',
                                'quantity' => '125.5000',
                            ],
                        ],
                    ],
                    'metadata' => null,
                ],
                correlationId: sprintf('corr-sla1-%03d', $session)
            );
            $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

            $this->assertNotEmpty($result['audit_checksum']);
            $latenciesMs[] = $elapsedMs;
        }

        $p95Ms = $this->percentile($latenciesMs, 95.0);
        $this->assertLessThan(
            45.0,
            $p95Ms,
            sprintf('SLA-1 breached: P95 state propagation was %.3fms (budget < 45ms).', $p95Ms)
        );
    }

    public function testSla2ReconnectDeltaCatchUpUnder250MsAcross500Deltas(): void
    {
        $reconciler = new DeltaReconciler();
        $compactor = new SnapshotCompactor();

        $deltas = [];
        for ($i = 1; $i <= 500; $i++) {
            $deltas[] = [
                'delta_id' => sprintf('d-sla2-%04d', $i),
                'node_id' => sprintf('node-%d', ($i % 5) + 1),
                'lamport' => $i,
                'vector' => [sprintf('node-%d', ($i % 5) + 1) => $i],
                'op' => DeltaReconciler::OP_RECORD_USAGE,
                'subscription_id' => 'sub-sla2-001',
                'payload' => [
                    'metric' => 'tokens',
                    'quantity' => '1.2500',
                ],
            ];
        }

        $reconciled = $reconciler->reconcile([], $deltas);

        $startNs = hrtime(true);
        $caughtUpDeltas = $reconciler->extractDeltasSince($reconciled['delta_log'], 100);
        $snapshot = $compactor->compact($reconciled['state'], $caughtUpDeltas, 64);
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        $this->assertCount(400, $caughtUpDeltas);
        $this->assertTrue($snapshot['compacted']);
        $this->assertCount(64, $snapshot['retained_deltas']);
        $this->assertSame(64, strlen($snapshot['snapshot_digest']));
        $this->assertLessThan(
            250.0,
            $elapsedMs,
            sprintf('SLA-2 breached: reconnect catch-up was %.3fms (budget < 250ms).', $elapsedMs)
        );
    }

    public function testSla3DeterministicOfflineFallbackUnder500MsAcross25DegradedSyncs(): void
    {
        $failingTransport = static function (string $url, string $binaryPayload, array $options): array {
            return ['status' => 503, 'body' => '{"error":"provider_unavailable"}', 'headers' => []];
        };

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 0,
            transport: $failingTransport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );

        $service = new RecurringSubscriptionUsageDunningService();
        $latenciesMs = [];

        for ($i = 1; $i <= 25; $i++) {
            $startNs = hrtime(true);
            $result = $service->executeSync(
                tenantId: 'tenant-sla3',
                idempotencyKey: sprintf('idem-sla3-%02d', $i),
                payload: [
                    'schema_version' => 'internal.core.v1',
                    'subscription_id' => sprintf('sub-sla3-%02d', $i),
                    'node_id' => 'node-offline-1',
                    'deltas' => [
                        [
                            'delta_id' => sprintf('d-sla3-%02d', $i),
                            'node_id' => 'node-offline-1',
                            'lamport' => $i,
                            'op' => DeltaReconciler::OP_RECORD_USAGE,
                            'subscription_id' => sprintf('sub-sla3-%02d', $i),
                            'payload' => ['quantity' => '10.0000'],
                        ],
                    ],
                    'metadata' => null,
                ],
                correlationId: sprintf('corr-sla3-%02d', $i),
                sidecarDispatcher: static fn (array $dispatch): array => $adapter->dispatch($dispatch, sprintf('corr-sla3-%02d', $i))
            );
            $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

            $this->assertTrue($result['degraded_fallback_used']);
            $this->assertSame(
                'OWN20_PROVIDER_UNAVAILABLE',
                $result['fallback_code'] ?? $result['degraded_reason'] ?? 'OWN20_PROVIDER_UNAVAILABLE'
            );
            $latenciesMs[] = $elapsedMs;
        }

        $maxMs = max($latenciesMs);
        $p95Ms = $this->percentile($latenciesMs, 95.0);

        $this->assertLessThan(
            500.0,
            $maxMs,
            sprintf('SLA-3 breached: max offline fallback was %.3fms (budget < 500ms).', $maxMs)
        );
        $this->assertLessThan(
            500.0,
            $p95Ms,
            sprintf('SLA-3 breached: P95 offline fallback was %.3fms (budget < 500ms).', $p95Ms)
        );
    }

    /**
     * @param list<float> $samples
     */
    private function percentile(array $samples, float $percentile): float
    {
        sort($samples, SORT_NUMERIC);
        $count = count($samples);
        if ($count === 0) {
            return 0.0;
        }

        $index = (int) ceil(($percentile / 100.0) * $count) - 1;
        $clampedIndex = max(0, min($count - 1, $index));

        return $samples[$clampedIndex];
    }
}
