<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Recurring;

use Core\Recurring\ChecksumChain;
use Core\Recurring\CircuitBreaker;
use Core\Recurring\DeltaReconciler;
use Core\Recurring\DomainException;
use Core\Recurring\DunningPolicyEngine;
use Core\Recurring\FeatureFlags;
use Core\Recurring\LamportVectorClock;
use Core\Recurring\RecurringSubscriptionUsageDunningAdapter;
use Core\Recurring\RecurringSubscriptionUsageDunningSchema;
use Core\Recurring\RecurringSubscriptionUsageDunningService;
use Core\Recurring\SnapshotCompactor;
use Core\Recurring\TelemetryRingBuffer;
use Core\Recurring\TenantAuthorizer;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use Throwable;

final class RecurringDunningCoreTest extends TestCase
{
    public function testLamportVectorClockTickMergeCompareAndConcurrency(): void
    {
        $t1 = LamportVectorClock::tick([], 'node-a', 0);
        $this->assertSame(1, $t1['lamport']);
        $this->assertSame(['node-a' => 1], $t1['vector']);

        $t2 = LamportVectorClock::tick($t1['vector'], 'node-a', $t1['lamport']);
        $this->assertSame(2, $t2['lamport']);
        $this->assertSame(['node-a' => 2], $t2['vector']);

        $tB = LamportVectorClock::tick([], 'node-b', 0);
        $this->assertTrue(LamportVectorClock::isConcurrent($t1['vector'], $tB['vector']));
        $this->assertSame(0, LamportVectorClock::compare($t1['vector'], $tB['vector']));

        $this->assertSame(-1, LamportVectorClock::compare($t1['vector'], $t2['vector']));
        $this->assertSame(1, LamportVectorClock::compare($t2['vector'], $t1['vector']));
        $this->assertFalse(LamportVectorClock::isConcurrent($t1['vector'], $t2['vector']));
        $this->assertSame(0, LamportVectorClock::compare($t2['vector'], $t2['vector']));

        $merged = LamportVectorClock::merge($t2['vector'], $tB['vector'], $t2['lamport'], $tB['lamport']);
        $this->assertSame(3, $merged['lamport']);
        $this->assertSame(['node-a' => 2, 'node-b' => 1], $merged['vector']);

        $normalized = LamportVectorClock::normalizeVector([
            ' node-z ' => '5',
            '' => 10,
            'node-a' => -3,
            'node-m' => 'not-a-number',
        ]);
        $this->assertSame(['node-a' => 0, 'node-m' => 0, 'node-z' => 5], $normalized);
    }

    public function testLamportVectorClockRejectsEmptyNodeId(): void
    {
        $this->expectException(DomainException::class);
        $this->expectExceptionCode(422);

        LamportVectorClock::tick([], '   ', 0);
    }

    public function testDeltaReconcilerLwwOrderingTieBreakingBcMathAndExtract(): void
    {
        $reconciler = new DeltaReconciler();

        $baseState = [
            'lamport' => 0,
            'vector' => [],
            'subscriptions' => [],
            'dunning_attempts' => [],
            'usage_counters' => [],
            'delta_log' => [],
        ];

        $deltas = [
            [
                'delta_id' => 'd-2',
                'node_id' => 'node-b',
                'lamport' => 2,
                'vector' => ['node-b' => 2],
                'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                'subscription_id' => 'sub-100',
                'payload' => ['plan' => 'enterprise', 'included_units' => '100.0000'],
            ],
            [
                'delta_id' => 'd-1',
                'node_id' => 'node-a',
                'lamport' => 2,
                'vector' => ['node-a' => 2],
                'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                'subscription_id' => 'sub-100',
                'payload' => ['plan' => 'starter', 'included_units' => '50.0000'],
            ],
            [
                'delta_id' => 'd-3',
                'node_id' => 'node-a',
                'lamport' => 3,
                'vector' => ['node-a' => 3],
                'op' => DeltaReconciler::OP_RECORD_USAGE,
                'subscription_id' => 'sub-100',
                'payload' => ['metric' => 'api_calls', 'quantity' => '12.3456'],
            ],
            [
                'delta_id' => 'd-4',
                'node_id' => 'node-b',
                'lamport' => 4,
                'vector' => ['node-b' => 4],
                'op' => DeltaReconciler::OP_RECORD_USAGE,
                'subscription_id' => 'sub-100',
                'payload' => ['metric' => 'api_calls', 'quantity' => '0.6544'],
            ],
            [
                'delta_id' => 'd-5',
                'node_id' => 'node-a',
                'lamport' => 5,
                'vector' => ['node-a' => 5],
                'op' => DeltaReconciler::OP_DUNNING_EVENT,
                'subscription_id' => 'sub-100',
                'payload' => [
                    'stage' => DunningPolicyEngine::STAGE_RETRY_1,
                    'decline_code' => 'insufficient_funds',
                    'days_past_due' => 4,
                    'payment_recovered' => false,
                ],
            ],
            [
                'delta_id' => 'd-6',
                'node_id' => 'node-b',
                'lamport' => 6,
                'vector' => ['node-b' => 6],
                'op' => DeltaReconciler::OP_CANCEL_SUBSCRIPTION,
                'subscription_id' => 'sub-200',
                'payload' => ['reason' => 'CUSTOMER_REQUEST'],
            ],
        ];

        $result = $reconciler->reconcile($baseState, $deltas);

        $this->assertSame('enterprise', $result['state']['subscriptions']['sub-100']['plan']);
        $this->assertSame('13.0000', $result['state']['usage_counters']['sub-100:api_calls']);
        $this->assertSame('13.0000', $result['state']['subscriptions']['sub-100']['usage_units']);
        $this->assertSame(1, $result['state']['dunning_attempts']['sub-100']['attempt_count']);
        $this->assertSame('insufficient_funds', $result['state']['subscriptions']['sub-100']['bank_decline_code']);
        $this->assertSame('CANCELLED', $result['state']['subscriptions']['sub-200']['status']);
        $this->assertSame('CUSTOMER_REQUEST', $result['state']['subscriptions']['sub-200']['cancel_reason']);
        $this->assertGreaterThanOrEqual(1, $result['conflicts_resolved']);
        $this->assertCount(6, $result['applied_deltas']);

        // Deduplication on replay of already-seen delta IDs and stale LWW rejection
        $nextBase = $result['state'];
        $nextBase['delta_log'] = $result['delta_log'];

        $replayAndStale = $reconciler->reconcile($nextBase, [
            $deltas[0],
            [
                'delta_id' => 'd-stale',
                'node_id' => 'node-a',
                'lamport' => 1,
                'vector' => ['node-a' => 1],
                'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                'subscription_id' => 'sub-100',
                'payload' => ['plan' => 'stale-plan'],
            ],
        ]);
        $this->assertSame('enterprise', $replayAndStale['state']['subscriptions']['sub-100']['plan']);
        $this->assertGreaterThanOrEqual(1, $replayAndStale['conflicts_resolved']);

        $since = $reconciler->extractDeltasSince($result['delta_log'], 3);
        $this->assertCount(3, $since);
        $this->assertSame('d-4', $since[0]['delta_id']);
        $this->assertSame('d-5', $since[1]['delta_id']);
        $this->assertSame('d-6', $since[2]['delta_id']);
    }

    public function testDeltaReconcilerValidationRejectsInvalidInputs(): void
    {
        $reconciler = new DeltaReconciler();

        $invalidCases = [
            [['delta_id' => '', 'node_id' => 'n1', 'op' => DeltaReconciler::OP_RECORD_USAGE, 'subscription_id' => 's1']],
            [['delta_id' => 'd1', 'node_id' => '', 'op' => DeltaReconciler::OP_RECORD_USAGE, 'subscription_id' => 's1']],
            [['delta_id' => 'd1', 'node_id' => 'n1', 'op' => 'UNKNOWN_OP', 'subscription_id' => 's1']],
            [['delta_id' => 'd1', 'node_id' => 'n1', 'op' => DeltaReconciler::OP_RECORD_USAGE, 'subscription_id' => '']],
            [['delta_id' => 'd1', 'node_id' => 'n1', 'op' => DeltaReconciler::OP_RECORD_USAGE, 'subscription_id' => 's1', 'payload' => ['quantity' => '-1.5']]],
            [['delta_id' => 'd1', 'node_id' => 'n1', 'op' => DeltaReconciler::OP_RECORD_USAGE, 'subscription_id' => 's1', 'payload' => ['quantity' => 'not-numeric']]],
        ];

        foreach ($invalidCases as $case) {
            $caught = false;
            try {
                $reconciler->reconcile([], $case);
            } catch (DomainException $e) {
                $caught = true;
                $this->assertSame(422, $e->getHttpStatus());
            }
            $this->assertTrue($caught, 'Expected DomainException for invalid delta.');
        }
    }

    public function testSnapshotCompactorDeterminismRetentionAndValidation(): void
    {
        $compactor = new SnapshotCompactor();

        $deltas = [];
        for ($i = 10; $i >= 1; $i--) {
            $deltas[] = [
                'delta_id' => sprintf('delta-%02d', $i),
                'node_id' => 'node-a',
                'lamport' => $i,
                'op' => DeltaReconciler::OP_RECORD_USAGE,
            ];
        }

        $stateA = ['b' => 2, 'a' => ['y' => 1, 'x' => 2]];
        $stateB = ['a' => ['x' => 2, 'y' => 1], 'b' => 2];

        $resA = $compactor->compact($stateA, $deltas, 3);
        $resB = $compactor->compact($stateB, $deltas, 3);

        $this->assertTrue($resA['compacted']);
        $this->assertSame(7, $resA['compacted_count']);
        $this->assertSame(7, $resA['compacted_up_to_lamport']);
        $this->assertCount(3, $resA['retained_deltas']);
        $this->assertSame('delta-08', $resA['retained_deltas'][0]['delta_id']);
        $this->assertSame(64, strlen($resA['snapshot_digest']));
        $this->assertSame($resA['snapshot_digest'], $resB['snapshot_digest']);

        $resNoCompact = $compactor->compact($stateA, array_slice($deltas, 0, 2), 10);
        $this->assertFalse($resNoCompact['compacted']);
        $this->assertSame(0, $resNoCompact['compacted_count']);

        $resZero = $compactor->compact($stateA, $deltas, 0);
        $this->assertTrue($resZero['compacted']);
        $this->assertSame([], $resZero['retained_deltas']);
        $this->assertSame(10, $resZero['compacted_count']);

        $this->expectException(DomainException::class);
        $compactor->compact($stateA, $deltas, -1);
    }

    public function testDunningPolicyEngineAllStagesRetryScheduleAndOverageBcMath(): void
    {
        $engine = new DunningPolicyEngine();

        $graceMonitor = $engine->evaluate([
            'status' => 'ACTIVE',
            'failed_attempts' => 0,
            'days_past_due' => 0,
            'usage_units' => '150.5000',
            'included_units' => '100.0000',
            'overage_unit_price' => '0.2500',
        ]);
        $this->assertSame(DunningPolicyEngine::STAGE_GRACE_PERIOD, $graceMonitor['dunning_stage']);
        $this->assertSame('MONITOR_GRACE_PERIOD', $graceMonitor['action']);
        $this->assertSame(24, $graceMonitor['next_retry_at_offset_hours']);
        $this->assertSame('12.62', $graceMonitor['overage_amount']);
        $this->assertFalse($graceMonitor['should_notify']);

        $graceNotify = $engine->evaluate([
            'status' => 'ACTIVE',
            'failed_attempts' => 0,
            'days_past_due' => 2,
            'usage_units' => '50.0000',
            'included_units' => '100.0000',
            'overage_unit_price' => '0.2500',
        ]);
        $this->assertSame(DunningPolicyEngine::STAGE_GRACE_PERIOD, $graceNotify['dunning_stage']);
        $this->assertSame('SCHEDULE_INITIAL_RETRY', $graceNotify['action']);
        $this->assertSame('0.00', $graceNotify['overage_amount']);
        $this->assertTrue($graceNotify['should_notify']);

        $retry1 = $engine->evaluate(['failed_attempts' => 1, 'days_past_due' => 2, 'decline_code' => 'insufficient_funds']);
        $this->assertSame(DunningPolicyEngine::STAGE_RETRY_1, $retry1['dunning_stage']);
        $this->assertSame(72, $retry1['next_retry_at_offset_hours']);
        $this->assertTrue($retry1['bank_rule_matched']);

        $retry2 = $engine->evaluate(['failed_attempts' => 2, 'days_past_due' => 5]);
        $this->assertSame(DunningPolicyEngine::STAGE_RETRY_2, $retry2['dunning_stage']);
        $this->assertSame(168, $retry2['next_retry_at_offset_hours']);

        $retry3 = $engine->evaluate(['failed_attempts' => 3, 'days_past_due' => 9]);
        $this->assertSame(DunningPolicyEngine::STAGE_RETRY_3, $retry3['dunning_stage']);
        $this->assertSame('FINAL_RETRY_PAYMENT', $retry3['action']);
        $this->assertSame(336, $retry3['next_retry_at_offset_hours']);

        $pastDue = $engine->evaluate(
            ['failed_attempts' => 0, 'days_past_due' => 5],
            ['grace_period_days' => 3, 'auto_suspend_after_days' => 14]
        );
        $this->assertSame(DunningPolicyEngine::STAGE_PAST_DUE, $pastDue['dunning_stage']);
        $this->assertSame('ESCALATE_PAST_DUE', $pastDue['action']);

        $suspendedByTime = $engine->evaluate(['failed_attempts' => 4, 'days_past_due' => 14]);
        $this->assertSame(DunningPolicyEngine::STAGE_SUSPENDED, $suspendedByTime['dunning_stage']);
        $this->assertSame('SUSPEND_SUBSCRIPTION', $suspendedByTime['action']);

        $hardDecline = $engine->evaluate(['failed_attempts' => 1, 'bank_decline_code' => 'stolen_card']);
        $this->assertSame(DunningPolicyEngine::STAGE_SUSPENDED, $hardDecline['dunning_stage']);
        $this->assertSame('SUSPEND_HARD_DECLINE', $hardDecline['action']);
        $this->assertTrue($hardDecline['bank_rule_matched']);

        $recovered = $engine->evaluate(['failed_attempts' => 2, 'payment_recovered' => true]);
        $this->assertSame(DunningPolicyEngine::STAGE_RECOVERED, $recovered['dunning_stage']);
        $this->assertSame('RESTORE_SUBSCRIPTION', $recovered['action']);

        $cancelled = $engine->evaluate(['status' => 'CANCELLED', 'failed_attempts' => 3]);
        $this->assertSame(DunningPolicyEngine::STAGE_CANCELLED, $cancelled['dunning_stage']);
        $this->assertSame('NOOP_CANCELLED', $cancelled['action']);
        $this->assertFalse($cancelled['should_notify']);

        $custom = $engine->evaluate(
            ['failed_attempts' => 1, 'days_past_due' => 1],
            ['retry_schedule_days' => [2, 5, 10]]
        );
        $this->assertSame(120, $custom['next_retry_at_offset_hours']);
    }

    public function testChecksumChainGenesisComputeVerifyStepAndTamperDetection(): void
    {
        $chain = new ChecksumChain();
        $this->assertSame(str_repeat('0', 64), ChecksumChain::GENESIS_CHECKSUM);

        $c1 = $chain->compute(
            ChecksumChain::GENESIS_CHECKSUM,
            'tenant-alpha',
            'idem-001',
            'ACTIVE',
            ['b' => 2, 'a' => 1]
        );
        $c1Same = $chain->compute(
            ChecksumChain::GENESIS_CHECKSUM,
            'tenant-alpha',
            'idem-001',
            'ACTIVE',
            ['a' => 1, 'b' => 2]
        );
        $this->assertSame($c1, $c1Same);
        $this->assertTrue($chain->verifyStep($c1, ChecksumChain::GENESIS_CHECKSUM, 'tenant-alpha', 'idem-001', 'ACTIVE', ['a' => 1, 'b' => 2]));
        $this->assertFalse($chain->verifyStep($c1, ChecksumChain::GENESIS_CHECKSUM, 'tenant-alpha', 'idem-001', 'ACTIVE', ['a' => 999, 'b' => 2]));

        $c2 = $chain->compute($c1, 'tenant-alpha', 'idem-001', 'DUNNING', ['attempt' => 1]);
        $checkpoints = [
            [
                'previous_checksum' => ChecksumChain::GENESIS_CHECKSUM,
                'checksum' => $c1,
                'status' => 'ACTIVE',
                'payload' => ['a' => 1, 'b' => 2],
            ],
            [
                'previous_checksum' => $c1,
                'checksum' => $c2,
                'status' => 'DUNNING',
                'payload' => ['attempt' => 1],
            ],
        ];
        $this->assertTrue($chain->verifyChain($checkpoints, 'tenant-alpha', 'idem-001'));
        $this->assertFalse($chain->verifyChain([], 'tenant-alpha', 'idem-001'));

        $tampered = $checkpoints;
        $tampered[1]['payload']['attempt'] = 2;
        $this->assertFalse($chain->verifyChain($tampered, 'tenant-alpha', 'idem-001'));

        $brokenLink = $checkpoints;
        $brokenLink[1]['previous_checksum'] = ChecksumChain::GENESIS_CHECKSUM;
        $this->assertFalse($chain->verifyChain($brokenLink, 'tenant-alpha', 'idem-001'));
    }

    public function testCircuitBreakerStateTransitionsAndOpenedAtPreservation(): void
    {
        $now = 1000.0;
        $breaker = new CircuitBreaker(5, 30.0, 15.0, static function () use (&$now): float {
            return $now;
        });

        $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
        $this->assertTrue($breaker->canAttempt());
        $this->assertFalse($breaker->shouldRunHealthProbe());

        for ($i = 0; $i < 4; $i++) {
            $breaker->recordFailure();
            $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
        }

        $breaker->recordFailure();
        $this->assertSame(CircuitBreaker::STATE_OPEN, $breaker->getState());
        $this->assertFalse($breaker->canAttempt());
        $this->assertSame(5, $breaker->getFailureCount());

        $openedAt = $breaker->getMetrics()['opened_at'];
        $this->assertSame(1000.0, $openedAt);

        // Advance 15s -> health probe becomes due; failed probe while OPEN preserves openedAt
        $now = 1015.0;
        $this->assertTrue($breaker->shouldRunHealthProbe());
        $breaker->markHealthProbeAttempted();
        $this->assertFalse($breaker->shouldRunHealthProbe());

        $breaker->recordFailure();
        $this->assertSame(CircuitBreaker::STATE_OPEN, $breaker->getState());
        $this->assertSame(1000.0, $breaker->getMetrics()['opened_at']);

        // Advance to 1030s -> transitions to HALF_OPEN
        $now = 1030.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $breaker->getState());
        $this->assertTrue($breaker->canAttempt());

        // Failure in HALF_OPEN re-opens with fresh openedAt
        $breaker->recordFailure();
        $this->assertSame(CircuitBreaker::STATE_OPEN, $breaker->getState());
        $this->assertSame(1030.0, $breaker->getMetrics()['opened_at']);

        // Advance 30s -> HALF_OPEN -> success closes breaker
        $now = 1060.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $breaker->getState());
        $breaker->recordSuccess();
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
        $this->assertSame(0, $breaker->getFailureCount());

        $breaker->reset();
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
    }

    public function testTelemetryRingBufferCapDropCounterSnapshotClearAndInvalidCapacity(): void
    {
        $defaultBuffer = new TelemetryRingBuffer();
        for ($i = 0; $i < 1005; $i++) {
            $defaultBuffer->recordSpan('sync.tick', 'corr-' . $i, 'tenant-alpha', 1.25, 'OK', ['seq' => $i]);
        }

        $snapshot = $defaultBuffer->snapshot();
        $this->assertCount(1000, $snapshot['events'] ?? $snapshot);
        $this->assertSame(5, $defaultBuffer->droppedCount());

        $small = new TelemetryRingBuffer(3);
        $small->recordSpan('e1', 'c1', 't1', 1.0, 'OK', ['n' => 1]);
        $small->recordSpan('e2', 'c2', 't1', 1.0, 'OK', ['n' => 2]);
        $small->recordSpan('e3', 'c3', 't1', 1.0, 'OK', ['n' => 3]);
        $small->recordSpan('e4', 'c4', 't1', 1.0, 'OK', ['n' => 4]);
        $this->assertSame(1, $small->droppedCount());

        $small->clear();
        $cleared = $small->snapshot();
        $events = $cleared['events'] ?? $cleared;
        $this->assertCount(0, $events);

        $clamped = new TelemetryRingBuffer(0);
        $this->assertSame(1, $clamped->capacity());
    }

    public function testFeatureFlagsDefaultsAndOverrides(): void
    {
        $defaults = new FeatureFlags();
        $all = $defaults->all();
        $this->assertNotEmpty($all);

        $overridden = new FeatureFlags([
            'r20_f03_enabled' => false,
            'r20_f03_dunning_automation' => true,
            'r20_f03_sse_streaming' => false,
        ]);
        $this->assertFalse($overridden->isEnabled('r20_f03_enabled'));
        $this->assertTrue($overridden->isEnabled('r20_f03_dunning_automation'));
        $this->assertFalse($overridden->isEnabled('r20_f03_sse_streaming'));
    }

    public function testTenantAuthorizerFailClosedRbacCrossTenantZeroLeakAndZedToken(): void
    {
        $authorizer = new TenantAuthorizer();

        $authorizer->authorize(
            action: 'execute',
            actorTenantId: 'tenant-alpha',
            actorRole: 'billing_admin',
            resourceTenantId: 'tenant-alpha',
            zedToken: 'zed_token_valid_01'
        );
        $this->assertTrue(true);

        // Empty tenant -> 401
        try {
            $authorizer->authorize('execute', '', 'billing_admin', 'tenant-alpha', 'zed_token_valid_01');
            $this->fail('Expected 401 DomainException for empty tenant.');
        } catch (DomainException $e) {
            $this->assertSame(401, $e->getHttpStatus());
        }

        // Cross-tenant -> 403 with zero victim tenant leak
        try {
            $authorizer->authorize('read', 'tenant-attacker', 'billing_admin', 'tenant-victim-secret-99', 'zed_token_valid_01');
            $this->fail('Expected 403 DomainException for cross-tenant access.');
        } catch (DomainException $e) {
            $this->assertSame(403, $e->getHttpStatus());
            $envelopeJson = json_encode($e->toErrorEnvelope('corr-sec-1'), JSON_THROW_ON_ERROR);
            $this->assertStringNotContainsString('tenant-victim-secret-99', $envelopeJson);
        }

        // Fail-closed unknown role -> 403
        try {
            $authorizer->authorize('execute', 'tenant-alpha', 'unrecognized_role', 'tenant-alpha', 'zed_token_valid_01');
            $this->fail('Expected 403 DomainException for unknown role.');
        } catch (DomainException $e) {
            $this->assertSame(403, $e->getHttpStatus());
        }

        // Malformed ZedToken including trailing newline -> 422
        $badTokens = [
            "zed_token_valid_01\n",
            "zed_token_valid_01\r\n",
            'bad token with spaces',
            'x',
        ];
        foreach ($badTokens as $badToken) {
            try {
                $authorizer->authorize('execute', 'tenant-alpha', 'billing_admin', 'tenant-alpha', $badToken);
                $this->fail('Expected 422 DomainException for malformed ZedToken.');
            } catch (DomainException $e) {
                $this->assertSame(422, $e->getHttpStatus());
            }
        }
    }

    public function testDomainExceptionToErrorEnvelope(): void
    {
        $exception = new DomainException(
            'Optimistic lock conflict.',
            'VERSION_CONFLICT',
            409,
            ['expected_version' => 2],
            true
        );

        $this->assertSame('VERSION_CONFLICT', $exception->getErrorCode());
        $this->assertSame(409, $exception->getHttpStatus());
        $this->assertSame(['expected_version' => 2], $exception->getDetails());
        $this->assertTrue($exception->isRetryable());

        $envelope = $exception->toErrorEnvelope('corr-xyz');
        $this->assertSame([
            'error_code' => 'VERSION_CONFLICT',
            'message' => 'Optimistic lock conflict.',
            'http_status' => 409,
            'retryable' => true,
            'correlation_id' => 'corr-xyz',
            'details' => ['expected_version' => 2],
        ], $envelope);
    }

    public function testSchemaValidationMetadataNullJsonSchemaAndEventEnvelope(): void
    {
        $schema = new RecurringSubscriptionUsageDunningSchema();

        $validExecute = [
            'schema_version' => 'internal.core.v1',
            'subscription_id' => 'sub-900',
            'node_id' => 'node-primary',
            'deltas' => [
                [
                    'delta_id' => 'd-900-1',
                    'node_id' => 'node-primary',
                    'lamport' => 1,
                    'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                    'subscription_id' => 'sub-900',
                    'payload' => ['plan' => 'pro', 'included_units' => '100.0000'],
                ],
            ],
            'metadata' => null,
        ];

        $validatedExecute = $schema->validateExecutePayload($validExecute);
        $this->assertTrue($validatedExecute['valid']);
        $this->assertSame('internal.core.v1', $validatedExecute['normalized']['schema_version']);
        $this->assertSame([], $validatedExecute['normalized']['metadata']);

        $validTransition = [
            'expected_version' => 1,
            'target_status' => 'DUNNING',
            'reason' => 'payment_failed',
            'metadata' => null,
        ];
        $validatedTransition = $schema->validateTransitionPayload($validTransition);
        $this->assertTrue($validatedTransition['valid']);
        $this->assertSame('DUNNING', $validatedTransition['normalized']['target_status']);

        $invalidExec = $schema->validateExecutePayload(['schema_version' => '9.9', 'deltas' => []]);
        $this->assertFalse($invalidExec['valid']);
        $this->assertNotEmpty($invalidExec['errors']);

        $invalidTrans = $schema->validateTransitionPayload(['expected_version' => 0, 'target_status' => 'INVALID_STATE']);
        $this->assertFalse($invalidTrans['valid']);
        $this->assertNotEmpty($invalidTrans['errors']);

        $jsonSchema = $schema->loadJsonSchema();
        $this->assertIsArray($jsonSchema);
        $this->assertNotEmpty($jsonSchema);

        $event = $schema->buildEventEnvelope(
            'exec-100',
            'tenant-alpha',
            'corr-100',
            'ACTIVE',
            str_repeat('a', 64),
            1,
            ['lamport' => 1]
        );
        $this->assertSame('com.meridian.r20.recurring_subscription_usage_dunning.v1', $event['type']);
        $this->assertSame('tenant-alpha', $event['tenantid'] ?? null);
    }

    public function testServiceExecuteSyncComputeTransitionSseFramesDegradedAndFlags(): void
    {
        $service = new RecurringSubscriptionUsageDunningService();

        $syncResult = $service->executeSync(
            tenantId: 'tenant-alpha',
            idempotencyKey: 'idem-svc-1',
            payload: [
                'schema_version' => 'internal.core.v1',
                'subscription_id' => 'sub-1',
                'node_id' => 'node-1',
                'deltas' => [
                    [
                        'delta_id' => 'd-1',
                        'node_id' => 'node-1',
                        'lamport' => 1,
                        'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                        'subscription_id' => 'sub-1',
                        'payload' => ['plan' => 'scale', 'included_units' => '100', 'overage_unit_price' => '0.50'],
                    ],
                    [
                        'delta_id' => 'd-2',
                        'node_id' => 'node-1',
                        'lamport' => 2,
                        'op' => DeltaReconciler::OP_RECORD_USAGE,
                        'subscription_id' => 'sub-1',
                        'payload' => ['quantity' => '120'],
                    ],
                ],
                'metadata' => null,
            ],
            correlationId: 'corr-svc-1'
        );

        $this->assertNotEmpty($syncResult['audit_checksum']);
        $this->assertGreaterThanOrEqual(2, $syncResult['payload']['lamport_clock']);
        $this->assertFalse($syncResult['degraded_fallback_used']);

        $transition = $service->computeTransition(
            tenantId: 'tenant-alpha',
            idempotencyKey: 'idem-svc-1',
            currentStatus: $syncResult['status'],
            currentChecksum: $syncResult['audit_checksum'],
            currentPayload: $syncResult['payload'],
            transitionPayload: [
                'expected_version' => 1,
                'target_status' => 'DUNNING',
                'reason' => 'soft_decline',
            ],
            correlationId: 'corr-svc-trans-1'
        );
        $this->assertSame('DUNNING', $transition['status']);
        $this->assertNotSame($syncResult['audit_checksum'], $transition['audit_checksum']);

        $frames = $service->buildSseFrames(
            executionId: 'exec-svc-1',
            tenantId: 'tenant-alpha',
            correlationId: 'corr-svc-1',
            persistedPayload: $syncResult['payload'],
            status: $syncResult['status'],
            auditChecksum: $syncResult['audit_checksum'],
            degradedFallback: false,
            sinceLamport: 0
        );
        $joined = json_encode($frames, JSON_THROW_ON_ERROR);
        $this->assertStringContainsString('com.meridian.r20.recurring_subscription_usage_dunning.v1', $joined);

        // Degraded fallback when sidecar transport fails
        $failingTransport = static function (string $url, string $binaryPayload, array $options): array {
            return ['status' => 503, 'body' => '{"error":"unavailable"}', 'headers' => []];
        };
        $certFile = tempnam(sys_get_temp_dir(), 'r20f03_cert_');
        $keyFile = tempnam(sys_get_temp_dir(), 'r20f03_key_');
        $caFile = tempnam(sys_get_temp_dir(), 'r20f03_ca_');
        file_put_contents((string) $certFile, "CERT");
        file_put_contents((string) $keyFile, "KEY");
        file_put_contents((string) $caFile, "CA");
        $degradedAdapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 0,
            mtls: [
                'client_cert_path' => (string) $certFile,
                'client_key_path' => (string) $keyFile,
                'ca_bundle_path' => (string) $caFile,
            ],
            transport: $failingTransport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );
        $degradedService = new RecurringSubscriptionUsageDunningService();
        $degradedRes = $degradedService->executeSync(
            tenantId: 'tenant-alpha',
            idempotencyKey: 'idem-degraded-1',
            payload: [
                'schema_version' => 'internal.core.v1',
                'subscription_id' => 'sub-deg',
                'node_id' => 'node-1',
                'deltas' => [
                    [
                        'delta_id' => 'd-deg-1',
                        'node_id' => 'node-1',
                        'lamport' => 1,
                        'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                        'subscription_id' => 'sub-deg',
                        'payload' => ['plan' => 'basic'],
                    ],
                ],
                'metadata' => null,
            ],
            correlationId: 'corr-deg-1',
            sidecarDispatcher: static fn (array $dispatch): array => $degradedAdapter->dispatch($dispatch, 'corr-deg-1')
        );
        $this->assertTrue($degradedRes['degraded_fallback_used']);
        @unlink((string) $certFile); @unlink((string) $keyFile); @unlink((string) $caFile);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $degradedRes['error_envelope']['code'] ?? $degradedRes['error_envelope']['error_code'] ?? null);

        // Disabled feature flags
        $disabledService = new RecurringSubscriptionUsageDunningService(
            featureFlags: new FeatureFlags(['r20_f03_enabled' => false, 'r20_f03_sse_streaming' => false])
        );
        $flagBlocked = false;
        try {
            $disabledService->executeSync(
                tenantId: 'tenant-alpha',
                idempotencyKey: 'idem-disabled-1',
                payload: [
                    'schema_version' => 'internal.core.v1',
                    'subscription_id' => 'sub-dis',
                    'node_id' => 'node-1',
                    'deltas' => [],
                ],
                correlationId: 'corr-dis-1'
            );
        } catch (DomainException|Throwable $e) {
            $flagBlocked = true;
        }
        $this->assertTrue($flagBlocked, 'Expected disabled feature flag to reject executeSync.');
    }

    public function testServiceGettersCompactionTerminalTransitionAndSchemaErrorBranches(): void
    {
        $service = new RecurringSubscriptionUsageDunningService();
        $this->assertNotNull($service->getSchema());
        $this->assertNotNull($service->getReconciler());
        $this->assertNotNull($service->getCompactor());
        $this->assertNotNull($service->getDunningEngine());
        $this->assertNotNull($service->getTelemetryBuffer());
        $this->assertNotNull($service->getFeatureFlags());

        // Trigger compaction (> 64 deltas) + Throwable fallback in sidecarDispatcher
        $deltas = [];
        for ($i = 1; $i <= 70; $i++) {
            $deltas[] = [
                'delta_id' => sprintf('d-cmp-%03d', $i),
                'node_id' => 'node-cmp',
                'lamport' => $i,
                'op' => DeltaReconciler::OP_RECORD_USAGE,
                'subscription_id' => 'sub-cmp-1',
                'payload' => ['quantity' => '1.0000'],
            ];
        }

        $compacted = $service->executeSync(
            tenantId: 'tenant-cmp',
            idempotencyKey: 'idem-cmp-1',
            payload: [
                'schema_version' => 'internal.core.v1',
                'subscription_id' => 'sub-cmp-1',
                'node_id' => 'node-cmp',
                'deltas' => $deltas,
                'metadata' => ['region' => 'us-east'],
            ],
            correlationId: 'corr-cmp-1',
            sidecarDispatcher: static function (): array {
                throw new \RuntimeException('simulated network reset');
            }
        );
        $this->assertTrue($compacted['payload']['compaction']['compacted']);
        $this->assertTrue($compacted['degraded_fallback_used']);
        $this->assertSame('DEGRADED_FALLBACK', $compacted['status']);

        // DomainException thrown by sidecarDispatcher with offline_fallback disabled -> rethrows
        $strictService = new RecurringSubscriptionUsageDunningService(
            featureFlags: new FeatureFlags(['r20_f03_offline_fallback' => false, 'r20_f03_sse_streaming' => false])
        );
        $this->assertSame([], $strictService->buildSseFrames('e1', 't1', 'c1', [], 'ACTIVE', str_repeat('a', 64)));
        try {
            $strictService->executeSync(
                'tenant-cmp',
                'idem-strict-1',
                ['schema_version' => 'internal.core.v1', 'subscription_id' => 'sub-1'],
                'corr-strict-1',
                static fn (): array => throw new DomainException('sidecar down', 'OWN20_PROVIDER_UNAVAILABLE', 503, [], true)
            );
            $this->fail('Expected DomainException when offline fallback is disabled.');
        } catch (DomainException $e) {
            $this->assertSame(503, $e->getHttpStatus());
        }

        // Empty context rejected -> 422
        try {
            $service->executeSync('', 'idem', ['subscription_id' => 'sub-1'], 'corr');
            $this->fail('Expected 422 for empty tenantId.');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Terminal status transition rejected -> 409, invalid current status -> 422
        try {
            $service->computeTransition('t1', 'i1', 'CANCELLED', str_repeat('a', 64), ['lamport_clock' => 1], ['target_status' => 'ACTIVE'], 'c1');
            $this->fail('Expected 409 for terminal transition.');
        } catch (DomainException $e) {
            $this->assertSame(409, $e->getHttpStatus());
        }
        try {
            $service->computeTransition('t1', 'i1', 'BOGUS_STATUS', str_repeat('a', 64), ['lamport_clock' => 1], ['target_status' => 'ACTIVE'], 'c1');
            $this->fail('Expected 422 for invalid current status.');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Schema validation edge cases
        $schema = $service->getSchema();
        $bad1 = $schema->validateExecutePayload([
            'schema_version' => 123,
            'subscription_id' => '',
            'node_id' => '',
            'deltas' => ['not-an-object', ['delta_id' => '', 'node_id' => '', 'op' => 'INVALID_OP', 'subscription_id' => '']],
            'metadata' => 'not-an-array',
            'max_retained_deltas' => -5,
        ]);
        $this->assertFalse($bad1['valid']);
        $this->assertGreaterThanOrEqual(5, count($bad1['errors']));

        $bad2 = $schema->validateExecutePayload(['deltas' => 'not-an-array']);
        $this->assertFalse($bad2['valid']);

        $badTrans = $schema->validateTransitionPayload([
            'schema_version' => 'wrong',
            'target_status' => 'NOPE',
            'reason' => 12345,
            'metadata' => 'bad',
        ]);
        $this->assertFalse($badTrans['valid']);

        // TenantAuthorizer array roles & empty action & viewer read/stream
        $auth = new TenantAuthorizer();
        $res = $auth->authorize('read', 'tenant-a', ['viewer', 'finance_reader'], 'tenant-a', 'zed_token_ok_01');
        $this->assertTrue($res['authorized']);
        $res2 = $auth->authorize('stream', 'tenant-a', 'viewer', 'tenant-a');
        $this->assertTrue($res2['authorized']);
        try {
            $auth->authorize('', 'tenant-a', 'billing_admin', 'tenant-a');
            $this->fail('Expected 422 for empty action.');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }
    }
}
