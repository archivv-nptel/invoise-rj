<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Ts;

use Core\Ts\ChecksumChain;
use Core\Ts\CircuitBreaker;
use Core\Ts\DomainException;
use Core\Ts\FeatureFlags;
use Core\Ts\StateMachineCompiler;
use Core\Ts\TelemetryRingBuffer;
use Core\Ts\TenantAuthorizer;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Core\Ts\TsBillingMeteringSidecarApiService;
use PHPUnit\Framework\TestCase;

final class TsBillingMeteringCoreTest extends TestCase
{
    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function validExecutePayload(array $overrides = []): array
    {
        return array_replace_recursive([
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'billing_period' => '2026-12',
            'currency' => 'USD',
            'metering_events' => [
                [
                    'event_id' => 'evt-001',
                    'metric_key' => 'api_calls',
                    'quantity' => 100,
                    'unit_price_minor' => 25,
                    'tax_rate_bps' => 825,
                    'recorded_at' => '2026-12-15T10:00:00Z',
                ],
                [
                    'event_id' => 'evt-002',
                    'metric_key' => 'storage_gb',
                    'quantity' => 10.5,
                    'unit_price_minor' => 200,
                    'tax_rate_bps' => 825,
                ],
            ],
            'metadata' => [
                'source' => 'unit_test',
            ],
        ], $overrides);
    }

    /**
     * @return array{nodes: list<array{id: string, type: string}>, edges: list<array{from: string, to: string}>}
     */
    private function validDag(): array
    {
        return [
            'nodes' => [
                ['id' => 'ingest', 'type' => 'meter_ingest'],
                ['id' => 'aggregate', 'type' => 'usage_aggregate'],
                ['id' => 'rate', 'type' => 'rate_evaluate'],
                ['id' => 'checkpoint', 'type' => 'checkpoint'],
            ],
            'edges' => [
                ['from' => 'ingest', 'to' => 'aggregate'],
                ['from' => 'aggregate', 'to' => 'rate'],
                ['from' => 'rate', 'to' => 'checkpoint'],
            ],
        ];
    }

    public function test_schema_constants_and_json_schema_loader(): void
    {
        $this->assertSame('internal.core.v1', TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION);
        $this->assertSame(
            'com.meridian.r20.ts_billing_metering_sidecar_api.v1',
            TsBillingMeteringSidecarApiSchema::EVENT_TYPE
        );
        $this->assertSame('R20', TsBillingMeteringSidecarApiSchema::OWNER);
        $this->assertSame('R20-F01', TsBillingMeteringSidecarApiSchema::FEATURE_ID);

        $schema = new TsBillingMeteringSidecarApiSchema();
        $jsonSchema = $schema->loadJsonSchema();
        $this->assertIsArray($jsonSchema);
        $this->assertNotEmpty($jsonSchema);
    }

    public function test_schema_validates_valid_execute_and_transition_payloads(): void
    {
        $schema = new TsBillingMeteringSidecarApiSchema();

        $executeResult = $schema->validateExecutePayload($this->validExecutePayload());
        $this->assertTrue($executeResult['valid']);
        $this->assertSame([], $executeResult['errors']);
        $this->assertSame('internal.core.v1', $executeResult['normalized']['schema_version']);
        $this->assertSame('2026-12', $executeResult['normalized']['billing_period']);
        $this->assertSame('USD', $executeResult['normalized']['currency']);
        $this->assertCount(2, $executeResult['normalized']['metering_events']);
        $this->assertArrayHasKey('dag', $executeResult['normalized']);

        $transitionResult = $schema->validateTransitionPayload([
            'schema_version' => 'internal.core.v1',
            'target_status' => 'COMPLETED',
            'checkpoint_note' => 'settlement_confirmed',
        ]);
        $this->assertTrue($transitionResult['valid']);
        $this->assertSame([], $transitionResult['errors']);
        $this->assertSame('COMPLETED', $transitionResult['normalized']['target_status']);
    }

    public function test_schema_rejects_invalid_execute_and_transition_payloads(): void
    {
        $schema = new TsBillingMeteringSidecarApiSchema();

        $this->assertFalse($schema->validateExecutePayload($this->validExecutePayload(['schema_version' => 'internal.core.v999']))['valid']);
        $this->assertFalse($schema->validateExecutePayload($this->validExecutePayload(['billing_period' => '2026-13']))['valid']);
        $this->assertFalse($schema->validateExecutePayload($this->validExecutePayload(['currency' => 'US']))['valid']);

        $emptyEvents = $this->validExecutePayload();
        $emptyEvents['metering_events'] = [];
        $this->assertFalse($schema->validateExecutePayload($emptyEvents)['valid']);

        $tooManyEvents = [];
        for ($i = 0; $i < 501; $i++) {
            $tooManyEvents[] = [
                'event_id' => sprintf('evt-%04d', $i),
                'metric_key' => 'api_calls',
                'quantity' => 1,
                'unit_price_minor' => 10,
            ];
        }
        $overflow = $this->validExecutePayload();
        $overflow['metering_events'] = $tooManyEvents;
        $this->assertFalse($schema->validateExecutePayload($overflow)['valid']);

        $negQty = $this->validExecutePayload();
        $negQty['metering_events'][0]['quantity'] = -5;
        $this->assertFalse($schema->validateExecutePayload($negQty)['valid']);

        $negPrice = $this->validExecutePayload();
        $negPrice['metering_events'][0]['unit_price_minor'] = -1;
        $this->assertFalse($schema->validateExecutePayload($negPrice)['valid']);

        $badTax = $this->validExecutePayload();
        $badTax['metering_events'][0]['tax_rate_bps'] = 10001;
        $this->assertFalse($schema->validateExecutePayload($badTax)['valid']);

        $badTime = $this->validExecutePayload();
        $badTime['metering_events'][0]['recorded_at'] = 'not-a-date';
        $this->assertFalse($schema->validateExecutePayload($badTime)['valid']);

        $badTransition = $schema->validateTransitionPayload([
            'schema_version' => 'wrong',
            'target_status' => 'NON_EXISTENT',
        ]);
        $this->assertFalse($badTransition['valid']);
        $this->assertNotEmpty($badTransition['errors']);
    }

    public function test_canonical_json_fingerprint_and_cloudevent_envelope(): void
    {
        $schema = new TsBillingMeteringSidecarApiSchema();

        $a = ['z' => 1, 'a' => ['d' => 4, 'b' => 2], 'list' => [3, 1, 2]];
        $b = ['a' => ['b' => 2, 'd' => 4], 'list' => [3, 1, 2], 'z' => 1];

        $this->assertSame($schema->canonicalJson($a), $schema->canonicalJson($b));
        $this->assertSame($schema->requestFingerprint($a), $schema->requestFingerprint($b));
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $schema->requestFingerprint($a));

        $envelope = $schema->buildEventEnvelope(
            'exec-001',
            'tenant-alpha',
            'CHECKPOINTED',
            str_repeat('a', 64),
            'corr-001',
            ['step' => 'checkpoint'],
            2,
            false
        );

        $this->assertSame('1.0', $envelope['specversion']);
        $this->assertSame(TsBillingMeteringSidecarApiSchema::EVENT_TYPE, $envelope['type']);
        $this->assertSame(TsBillingMeteringSidecarApiSchema::EVENT_SOURCE, $envelope['source']);
        $this->assertSame('exec-001', $envelope['subject']);
        $this->assertSame('tenant-alpha', $envelope['tenantid']);
        $this->assertSame('corr-001', $envelope['correlationid']);
        $this->assertSame('internal.core.v1', $envelope['schemaversion']);
        $this->assertSame('CHECKPOINTED', $envelope['data']['status']);
        $this->assertSame(2, $envelope['data']['sequence']);
    }

    public function test_state_machine_compiler_dag_validation_and_bounds(): void
    {
        $compiler = new StateMachineCompiler();

        $compiled1 = $compiler->compileDag($this->validDag());
        $compiled2 = $compiler->compileDag($this->validDag());

        $this->assertSame(['ingest', 'aggregate', 'rate', 'checkpoint'], $compiled1['order']);
        $this->assertSame(4, $compiled1['node_count']);
        $this->assertSame(3, $compiled1['edge_count']);
        $this->assertSame(4, $compiled1['max_depth']);
        $this->assertSame($compiled1['dag_hash'], $compiled2['dag_hash']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $compiled1['dag_hash']);

        // Cycle detection
        try {
            $compiler->compileDag([
                'nodes' => [
                    ['id' => 'a', 'type' => 'meter_ingest'],
                    ['id' => 'b', 'type' => 'rate_evaluate'],
                ],
                'edges' => [
                    ['from' => 'a', 'to' => 'b'],
                    ['from' => 'b', 'to' => 'a'],
                ],
            ]);
            $this->fail('Expected cycle detection exception');
        } catch (DomainException $e) {
            $this->assertSame('CYCLE_DETECTED', $e->getErrorCode());
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Self-loop detection
        try {
            $compiler->compileDag([
                'nodes' => [['id' => 'a', 'type' => 'meter_ingest']],
                'edges' => [['from' => 'a', 'to' => 'a']],
            ]);
            $this->fail('Expected self-loop exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Exceeds MAX_DAG_NODES (64)
        $nodes65 = [];
        $edges64 = [];
        for ($i = 0; $i < 65; $i++) {
            $nodes65[] = ['id' => "n{$i}", 'type' => 'meter_ingest'];
            if ($i > 0) {
                $edges64[] = ['from' => 'n0', 'to' => "n{$i}"];
            }
        }
        try {
            $compiler->compileDag(['nodes' => $nodes65, 'edges' => $edges64]);
            $this->fail('Expected node bound exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Exceeds MAX_DAG_DEPTH (16)
        $deepNodes = [];
        $deepEdges = [];
        for ($i = 0; $i < 17; $i++) {
            $deepNodes[] = ['id' => "d{$i}", 'type' => 'usage_aggregate'];
            if ($i > 0) {
                $deepEdges[] = ['from' => 'd' . ($i - 1), 'to' => "d{$i}"];
            }
        }
        try {
            $compiler->compileDag(['nodes' => $deepNodes, 'edges' => $deepEdges]);
            $this->fail('Expected depth bound exception');
        } catch (DomainException $e) {
            $this->assertSame('DAG_DEPTH_EXCEEDED', $e->getErrorCode());
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Unreachable isolated orphan node
        try {
            $compiler->compileDag([
                'nodes' => [
                    ['id' => 'a', 'type' => 'meter_ingest'],
                    ['id' => 'b', 'type' => 'rate_evaluate'],
                    ['id' => 'orphan', 'type' => 'checkpoint'],
                ],
                'edges' => [
                    ['from' => 'a', 'to' => 'b'],
                ],
            ]);
            $this->fail('Expected unreachable orphan node exception');
        } catch (DomainException $e) {
            $this->assertSame('UNREACHABLE_NODE', $e->getErrorCode());
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Unknown node type
        try {
            $compiler->compileDag([
                'nodes' => [['id' => 'a', 'type' => 'invalid_node_type']],
                'edges' => [],
            ]);
            $this->fail('Expected invalid node type exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }
    }

    public function test_state_machine_transitions(): void
    {
        $compiler = new StateMachineCompiler();

        $this->assertTrue($compiler->canTransition('QUEUED', 'VALIDATED'));
        $this->assertTrue($compiler->canTransition('VALIDATED', 'METERING'));
        $this->assertTrue($compiler->canTransition('METERING', 'CHECKPOINTED'));
        $this->assertTrue($compiler->canTransition('CHECKPOINTED', 'COMPLETED'));
        $this->assertTrue($compiler->canTransition('DEGRADED_FALLBACK', 'COMPLETED'));
        $this->assertFalse($compiler->canTransition('COMPLETED', 'METERING'));
        $this->assertFalse($compiler->canTransition('FAILED', 'COMPLETED'));
        $this->assertFalse($compiler->canTransition('CANCELLED', 'QUEUED'));

        $compiler->assertTransition('CHECKPOINTED', 'COMPLETED');

        try {
            $compiler->assertTransition('COMPLETED', 'METERING');
            $this->fail('Expected INVALID_STATE_TRANSITION');
        } catch (DomainException $e) {
            $this->assertSame('INVALID_STATE_TRANSITION', $e->getErrorCode());
            $this->assertSame(409, $e->getHttpStatus());
        }
    }

    public function test_checksum_chain_verification_and_tamper_detection(): void
    {
        $chain = new ChecksumChain();

        $c1 = $chain->compute(ChecksumChain::GENESIS_CHECKSUM, 'tenant-a', 'idem-1', 'QUEUED', ['step' => 1]);
        $c2 = $chain->compute($c1, 'tenant-a', 'idem-1', 'VALIDATED', ['step' => 2]);
        $c3 = $chain->compute($c2, 'tenant-a', 'idem-1', 'CHECKPOINTED', ['step' => 3]);

        $this->assertTrue($chain->verifyStep($c1, ChecksumChain::GENESIS_CHECKSUM, 'tenant-a', 'idem-1', 'QUEUED', ['step' => 1]));
        $this->assertFalse($chain->verifyStep($c1, ChecksumChain::GENESIS_CHECKSUM, 'tenant-a', 'idem-1', 'QUEUED', ['step' => 999]));
        $this->assertFalse($chain->verifyStep($c1, ChecksumChain::GENESIS_CHECKSUM, 'tenant-b', 'idem-1', 'QUEUED', ['step' => 1]));

        $checkpoints = [
            ['previous_checksum' => ChecksumChain::GENESIS_CHECKSUM, 'audit_checksum' => $c1, 'status' => 'QUEUED', 'payload' => ['step' => 1]],
            ['previous_checksum' => $c1, 'audit_checksum' => $c2, 'status' => 'VALIDATED', 'payload' => ['step' => 2]],
            ['previous_checksum' => $c2, 'audit_checksum' => $c3, 'status' => 'CHECKPOINTED', 'payload' => ['step' => 3]],
        ];

        $this->assertTrue($chain->verifyChain($checkpoints, 'tenant-a', 'idem-1'));

        $tampered = $checkpoints;
        $tampered[1]['payload']['step'] = 99;
        $this->assertFalse($chain->verifyChain($tampered, 'tenant-a', 'idem-1'));
    }

    public function test_telemetry_ring_buffer_bounds_at_1000_events(): void
    {
        $buffer = new TelemetryRingBuffer();
        $this->assertSame(1000, $buffer->capacity());

        for ($i = 1; $i <= 1250; $i++) {
            $buffer->recordSpan("span-{$i}", "corr-{$i}", 'tenant-a', 1.25, 'OK', ['seq' => $i]);
        }

        $this->assertSame(1000, $buffer->count());
        $this->assertSame(250, $buffer->droppedCount());

        $snapshot = $buffer->snapshot();
        $this->assertCount(1000, $snapshot);
        $this->assertSame('span-251', $snapshot[0]['name']);
        $this->assertSame('span-1250', $snapshot[999]['name']);

        $buffer->clear();
        $this->assertSame(0, $buffer->count());
    }

    public function test_feature_flags_defaults_and_overrides(): void
    {
        $flags = new FeatureFlags(['r20_f01_sse_streaming' => false]);
        $this->assertTrue($flags->isEnabled('r20_f01_enabled'));
        $this->assertFalse($flags->isEnabled('r20_f01_sse_streaming'));
        $this->assertTrue($flags->isEnabled('r20_f01_offline_fallback'));
        $this->assertFalse($flags->isEnabled('unknown_flag'));
        $this->assertArrayHasKey('r20_f01_otel_spans', $flags->all());
    }

    public function test_circuit_breaker_thresholds_probe_and_recovery(): void
    {
        $now = 1000.0;
        $breaker = new CircuitBreaker(5, 30.0, 15.0, static function () use (&$now): float {
            return $now;
        });

        for ($i = 1; $i <= 4; $i++) {
            $breaker->recordFailure();
            $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
            $this->assertTrue($breaker->canAttempt());
        }

        // 5th failure opens circuit
        $breaker->recordFailure();
        $this->assertSame(CircuitBreaker::STATE_OPEN, $breaker->getState());
        $this->assertFalse($breaker->canAttempt());
        $this->assertFalse($breaker->shouldRunHealthProbe());

        // After 15s, health probe is allowed
        $now = 1015.0;
        $this->assertTrue($breaker->shouldRunHealthProbe());
        $breaker->markHealthProbeAttempted();
        $this->assertFalse($breaker->shouldRunHealthProbe());

        // After 30s, transitions to HALF_OPEN
        $now = 1030.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $breaker->getState());
        $this->assertTrue($breaker->canAttempt());

        // Failure in HALF_OPEN re-opens
        $breaker->recordFailure();
        $this->assertSame(CircuitBreaker::STATE_OPEN, $breaker->getState());

        // After another 30s, HALF_OPEN -> success -> CLOSED
        $now = 1060.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $breaker->getState());
        $breaker->recordSuccess();
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $breaker->getState());
        $this->assertSame(0, $breaker->getFailureCount());

        $metrics = $breaker->getMetrics();
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $metrics['state']);
        $breaker->reset();
    }

    public function test_tenant_authorizer_fail_closed_rbac_and_zed_token(): void
    {
        $auth = new TenantAuthorizer();

        $ok = $auth->authorize('execute', 'tenant-a', 'billing_operator', 'tenant-a', 'zt_v1_validtoken12345');
        $this->assertTrue($ok['authorized']);
        $this->assertSame('zt_v1_validtoken12345', $ok['zed_token']);

        // Missing tenant -> 401
        try {
            $auth->authorize('read', null, 'billing_reader');
            $this->fail('Expected 401');
        } catch (DomainException $e) {
            $this->assertSame(401, $e->getHttpStatus());
        }

        // Reader attempting write -> 403
        try {
            $auth->authorize('execute', 'tenant-a', 'billing_reader');
            $this->fail('Expected 403');
        } catch (DomainException $e) {
            $this->assertSame(403, $e->getHttpStatus());
        }

        // Cross-tenant IDOR -> 403 with zero target tenant leak
        try {
            $auth->authorize('read', 'tenant-attacker', 'billing_admin', 'tenant-victim');
            $this->fail('Expected 403');
        } catch (DomainException $e) {
            $this->assertSame(403, $e->getHttpStatus());
            $this->assertStringNotContainsString('tenant-victim', json_encode($e->getDetails(), JSON_THROW_ON_ERROR));
        }

        // Malformed ZedToken -> 422
        try {
            $auth->authorize('read', 'tenant-a', 'billing_reader', 'tenant-a', 'bad');
            $this->fail('Expected 422');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }
    }

    public function test_service_pipeline_transition_sse_and_degraded_fallback(): void
    {
        $service = new TsBillingMeteringSidecarApiService();

        $result = $service->executePipeline(
            'tenant-svc',
            'idem-svc-001',
            $this->validExecutePayload(),
            'corr-svc-001'
        );

        $this->assertSame('internal.core.v1', $result['schema_version']);
        $this->assertSame('CHECKPOINTED', $result['status']);
        $this->assertFalse($result['degraded_fallback_used']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $result['audit_checksum']);
        $this->assertSame(4600, $result['payload']['metering_summary']['subtotal_minor']);
        $this->assertGreaterThan(0, $service->getTelemetryBuffer()->count());

        $transitioned = $service->computeTransition(
            'tenant-svc',
            'idem-svc-001',
            $result['status'],
            $result['audit_checksum'],
            $result['payload'],
            [
                'schema_version' => 'internal.core.v1',
                'target_status' => 'COMPLETED',
                'checkpoint_note' => 'reconciled',
            ],
            'corr-svc-002'
        );

        $this->assertSame('COMPLETED', $transitioned['status']);
        $this->assertSame($result['audit_checksum'], $transitioned['previous_checksum']);
        $this->assertNotSame($result['audit_checksum'], $transitioned['audit_checksum']);

        $frames = $service->buildSseFrames(
            'exec-svc-001',
            'tenant-svc',
            'corr-svc-002',
            $transitioned['payload'],
            $transitioned['status'],
            $transitioned['audit_checksum'],
            false
        );
        $this->assertNotEmpty($frames);
        $this->assertSame(TsBillingMeteringSidecarApiSchema::EVENT_TYPE, $frames[0]['event']);

        // Degraded fallback path
        $degraded = $service->executePipeline(
            'tenant-svc',
            'idem-svc-degraded',
            $this->validExecutePayload(),
            'corr-svc-deg',
            static fn (): array => [
                'ok' => false,
                'degraded_fallback_used' => true,
                'sidecar_result' => [],
                'error_envelope' => [
                    'code' => 'OWN20_PROVIDER_UNAVAILABLE',
                    'retryable' => true,
                    'degraded_fallback_used' => true,
                    'correlation_id' => 'corr-svc-deg',
                ],
            ]
        );

        $this->assertSame('DEGRADED_FALLBACK', $degraded['status']);
        $this->assertTrue($degraded['degraded_fallback_used']);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $degraded['error_envelope']['code']);
        $this->assertSame('deterministic_local_l1', $degraded['payload']['offline_fallback']['fallback_mode']);
    }

    public function test_domain_exception_envelope_and_schema_edge_validations(): void
    {
        $ex = new DomainException('Conflict occurred', 'IDEMPOTENCY_CONFLICT', 409, ['key' => 'k1'], true);
        $this->assertTrue($ex->isRetryable());
        $envelope = $ex->toErrorEnvelope('corr-ex-1');
        $this->assertSame('IDEMPOTENCY_CONFLICT', $envelope['error_code']);
        $this->assertSame(409, $envelope['http_status']);
        $this->assertTrue($envelope['retryable']);
        $this->assertSame('corr-ex-1', $envelope['correlation_id']);

        $schema = new TsBillingMeteringSidecarApiSchema();

        // Metadata > 32 keys rejected
        $p = $this->validExecutePayload();
        $p['metadata'] = [];
        for ($i = 0; $i < 33; $i++) {
            $p['metadata']["k{$i}"] = "v{$i}";
        }
        $res = $schema->validateExecutePayload($p);
        $this->assertFalse($res['valid']);

        // Invalid billing_period month 13 rejected
        $p2 = $this->validExecutePayload();
        $p2['billing_period'] = '2026-13';
        $res2 = $schema->validateExecutePayload($p2);
        $this->assertFalse($res2['valid']);

        // Non-array DAG and malformed DAG nodes/edges rejected
        $p3 = $this->validExecutePayload();
        $p3['dag'] = 'not-an-array';
        $res3 = $schema->validateExecutePayload($p3);
        $this->assertFalse($res3['valid']);

        $p4 = $this->validExecutePayload();
        $p4['dag'] = ['nodes' => 'bad', 'edges' => 'bad'];
        $res4 = $schema->validateExecutePayload($p4);
        $this->assertFalse($res4['valid']);

        $p5 = $this->validExecutePayload();
        $p5['dag'] = [
            'nodes' => [['id' => '', 'type' => ''], 'not-an-array'],
            'edges' => [['from' => '', 'to' => ''], 'not-an-array'],
        ];
        $res5 = $schema->validateExecutePayload($p5);
        $this->assertFalse($res5['valid']);

        $p6 = $this->validExecutePayload();
        $p6['schema_version'] = 'internal.core.v999';
        $p6['account_id'] = '';
        $p6['billing_period'] = 'invalid';
        $p6['metadata'] = 'not-an-array';
        $res6 = $schema->validateExecutePayload($p6);
        $this->assertFalse($res6['valid']);

        // Invalid transition payload cases
        $t1 = $schema->validateTransitionPayload(['schema_version' => 'internal.core.v0', 'target_status' => 'COMPLETED']);
        $this->assertFalse($t1['valid']);

        $t2 = $schema->validateTransitionPayload(['schema_version' => 'internal.core.v1', 'target_status' => 'INVALID_STATE']);
        $this->assertFalse($t2['valid']);

        $t3 = $schema->validateTransitionPayload([
            'schema_version' => 'internal.core.v1',
            'target_status' => 'COMPLETED',
            'checkpoint_note' => str_repeat('a', 600),
            'payload_delta' => 'not-an-array',
        ]);
        $this->assertFalse($t3['valid']);

        // loadJsonSchema + invalid usage_events edge cases
        $jsonSchema = $schema->loadJsonSchema();
        $this->assertArrayHasKey('$schema', $jsonSchema);

        $badEvents = $this->validExecutePayload();
        $badEvents['currency'] = 'usd';
        $badEvents['metering_events'] = [
            ['event_id' => '', 'metric_key' => 'bad space', 'quantity' => -5, 'unit_price_minor' => -1, 'timestamp' => 'not-a-date'],
        ];
        $resBad = $schema->validateExecutePayload($badEvents);
        $this->assertFalse($resBad['valid']);
        $this->assertNotEmpty($resBad['errors']);

        $emptyEvents = $this->validExecutePayload();
        $emptyEvents['metering_events'] = 'not-an-array';
        $resEmpty = $schema->validateExecutePayload($emptyEvents);
        $this->assertFalse($resEmpty['valid']);

    }

    public function test_state_machine_compiler_edge_cases(): void
    {
        $compiler = new StateMachineCompiler();

        // Empty DAG
        try {
            $compiler->compileDag(['nodes' => [], 'edges' => []]);
            $this->fail('Expected empty DAG exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Duplicate node IDs
        try {
            $compiler->compileDag([
                'nodes' => [
                    ['id' => 'dup', 'type' => 'meter_ingest'],
                    ['id' => 'dup', 'type' => 'checkpoint'],
                ],
                'edges' => [],
            ]);
            $this->fail('Expected duplicate node exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Edge referencing unknown node
        try {
            $compiler->compileDag([
                'nodes' => [['id' => 'n1', 'type' => 'meter_ingest']],
                'edges' => [['from' => 'n1', 'to' => 'missing']],
            ]);
            $this->fail('Expected missing node edge exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }

        // Exceeds MAX_DAG_EDGES (128)
        $nodes = [];
        for ($i = 0; $i < 20; $i++) {
            $nodes[] = ['id' => "e{$i}", 'type' => 'usage_aggregate'];
        }
        $edges = [];
        for ($i = 0; $i < 19; $i++) {
            for ($j = $i + 1; $j < 20 && count($edges) < 129; $j++) {
                $edges[] = ['from' => "e{$i}", 'to' => "e{$j}"];
            }
        }
        try {
            $compiler->compileDag(['nodes' => $nodes, 'edges' => $edges]);
            $this->fail('Expected edge bound exception');
        } catch (DomainException $e) {
            $this->assertSame(422, $e->getHttpStatus());
        }
    }
}
