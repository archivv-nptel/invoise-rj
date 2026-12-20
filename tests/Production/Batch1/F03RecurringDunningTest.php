<?php

declare(strict_types=1);

namespace Tests\Production\Batch1;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Controllers\F03RecurringDunningController;
use App\Production\Batch1\Repositories\F03RecurringDunningRepository;
use App\Production\Batch1\Services\F03RecurringDunningService;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F03RecurringDunningTest extends TestCase
{
    private const SIGNING_SECRET = 'meridian-r20-f03-test-signing-secret-32bytes';

    private const TOKEN_TENANT_A_WRITE = 'tok_f03_tenant_a_write_secret';

    private const TOKEN_TENANT_A_READ = 'tok_f03_tenant_a_read_secret';

    private const TOKEN_TENANT_A_FORBIDDEN = 'tok_f03_tenant_a_viewer_secret';

    private const TOKEN_TENANT_B_WRITE = 'tok_f03_tenant_b_write_secret';

    private F03RecurringDunningRepository $repository;

    private TenantResilienceGuard $resilienceGuard;

    private F03RecurringDunningService $service;

    private F03RecurringDunningController $controller;

    protected function setUp(): void
    {
        parent::setUp();

        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);

        $capsule = new Capsule();
        $capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $capsule->setAsGlobal();
        $capsule->bootEloquent();

        $schema = $capsule->schema();

        $schema->create('invoise_api_keys', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('actor_id');
            $table->string('key_name');
            $table->string('token_hash')->unique();
            $table->text('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $schema->create('invoise_rj_core_f03_state_f03', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('actor_id');
            $table->string('idempotency_key');
            $table->string('status');
            $table->integer('version')->default(1);
            $table->text('payload_json');
            $table->text('result_json');
            $table->string('audit_checksum');
            $table->string('event_type');
            $table->boolean('degraded_fallback_used')->default(false);
            $table->integer('latency_ms')->default(0);
            $table->timestamp('deleted_at')->nullable();
            $table->timestamp('created_at')->nullable();
            $table->timestamp('updated_at')->nullable();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $schema->create('invoise_rj_usage_quota_ledger', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('feature_id')->index();
            $table->string('record_id')->index();
            $table->integer('units_consumed');
            $table->string('audit_checksum');
            $table->timestamp('recorded_at');
        });

        $this->seedApiKey('key_a_write', 'tenant_a', 'actor_a_writer', self::TOKEN_TENANT_A_WRITE, ['billing:write', 'billing:read']);
        $this->seedApiKey('key_a_read', 'tenant_a', 'actor_a_reader', self::TOKEN_TENANT_A_READ, ['billing:read']);
        $this->seedApiKey('key_a_viewer', 'tenant_a', 'actor_a_viewer', self::TOKEN_TENANT_A_FORBIDDEN, ['viewer']);
        $this->seedApiKey('key_b_write', 'tenant_b', 'actor_b_writer', self::TOKEN_TENANT_B_WRITE, ['billing:write', 'billing:read']);

        $this->repository = new F03RecurringDunningRepository();
        $this->resilienceGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 120,
        );
        $this->service = new F03RecurringDunningService(
            repository: $this->repository,
            resilienceGuard: $this->resilienceGuard,
            signingSecret: self::SIGNING_SECRET,
        );
        $this->controller = new F03RecurringDunningController(
            authGuard: new InvoiseAuthGuard(),
            service: $this->service,
        );
    }

    public function testLamportClockOrderingAndDeterministicSnapshotCompaction(): void
    {
        $deltasOrderA = [
            [
                'delta_id' => 'd_03',
                'node_id' => 'node_b',
                'lamport_ts' => 5,
                'vector_clock' => ['node_a' => 2, 'node_b' => 5],
                'operation' => 'credit',
                'amount_cents' => 1500,
                'usage_units' => 0,
            ],
            [
                'delta_id' => 'd_01',
                'node_id' => 'node_a',
                'lamport_ts' => 2,
                'vector_clock' => ['node_a' => 2],
                'operation' => 'charge',
                'amount_cents' => 5000,
                'usage_units' => 10,
            ],
            [
                'delta_id' => 'd_02',
                'node_id' => 'node_a',
                'lamport_ts' => 4,
                'vector_clock' => ['node_a' => 4, 'node_b' => 1],
                'operation' => 'usage_meter',
                'amount_cents' => 2500,
                'usage_units' => 25,
            ],
            // Duplicate delta_id should be deduplicated idempotently
            [
                'delta_id' => 'd_01',
                'node_id' => 'node_a',
                'lamport_ts' => 2,
                'vector_clock' => ['node_a' => 2],
                'operation' => 'charge',
                'amount_cents' => 5000,
                'usage_units' => 10,
            ],
        ];

        $deltasOrderB = array_reverse($deltasOrderA);

        $reqA = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_meridian_001',
            'customer_id' => 'cust_001',
            'billing_cycle' => 'usage_metered',
            'currency' => 'USD',
            'current_time_epoch' => 1760000000,
            'base_balance_cents' => 1000,
            'snapshot_threshold' => 3,
            'deltas' => $deltasOrderA,
            'dunning_steps' => [],
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_lamport_a',
        ]);

        $reqB = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_meridian_001',
            'customer_id' => 'cust_001',
            'billing_cycle' => 'usage_metered',
            'currency' => 'USD',
            'current_time_epoch' => 1760000000,
            'base_balance_cents' => 1000,
            'snapshot_threshold' => 3,
            'deltas' => $deltasOrderB,
            'dunning_steps' => [],
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_lamport_b',
        ]);

        $resA = $this->controller->execute($reqA);
        $resB = $this->controller->execute($reqB);

        $this->assertSame(201, $resA->getStatusCode());
        $this->assertSame(201, $resB->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $resA->headers->get('Cache-Control'));

        $bodyA = $resA->getData(true);
        $bodyB = $resB->getData(true);
        $this->assertIsArray($bodyA);
        $this->assertIsArray($bodyB);

        $recA = $bodyA['data']['result']['reconciliation'];
        $recB = $bodyB['data']['result']['reconciliation'];

        $this->assertSame(['d_01', 'd_02', 'd_03'], $recA['ordered_delta_ids']);
        $this->assertSame(['d_01', 'd_02', 'd_03'], $recB['ordered_delta_ids']);
        $this->assertSame(1, $recA['deduplicated_count']);
        $this->assertSame(5, $recA['lamport_clock']);
        $this->assertSame(['node_a' => 4, 'node_b' => 5], $recA['vector_clock']);
        // 1000 base + 5000 charge + 2500 usage_meter - 1500 credit = 7000
        $this->assertSame(7000, $recA['net_balance_cents']);
        $this->assertSame(35, $recA['total_usage_units']);

        // Deterministic snapshot compaction: identical digest regardless of input permutation
        $this->assertTrue($recA['snapshot']['compacted']);
        $this->assertSame(3, $recA['snapshot']['compacted_delta_count']);
        $this->assertSame([], $recA['snapshot']['retained_delta_ids']);
        $this->assertSame($recA['snapshot']['snapshot_digest'], $recB['snapshot']['snapshot_digest']);
        $this->assertSame($bodyA['data']['audit_checksum'], $bodyB['data']['audit_checksum']);

        // CloudEvents 1.0 envelope verification
        $cloudEvent = $bodyA['data']['result']['cloud_event'];
        $this->assertSame('1.0', $cloudEvent['specversion']);
        $this->assertSame(F03RecurringDunningService::EVENT_TYPE, $cloudEvent['type']);
        $this->assertSame('tenant_a', $cloudEvent['tenantid']);
        $this->assertNotEmpty($cloudEvent['signature_sha256']);
    }

    public function testNonShortCircuitingDunningAndCooldownEnforcedInDegradedMode(): void
    {
        $now = 1760010000;
        $steps = [
            // Step 1: in active cooldown (last attempt 60s ago, cooldown 3600s) -> MUST be skipped_cooldown
            [
                'step_id' => 'step_1_email_cooldown',
                'channel' => 'email',
                'delay_seconds' => 0,
                'cooldown_seconds' => 3600,
                'last_attempt_at' => $now - 60,
                'attempt_count' => 1,
                'max_attempts' => 3,
                'requires_live_gateway' => false,
            ],
            // Step 2: eligible (cooldown expired) -> MUST execute (proves non-short-circuiting past Step 1)
            [
                'step_id' => 'step_2_sms_eligible',
                'channel' => 'sms',
                'delay_seconds' => 0,
                'cooldown_seconds' => 600,
                'last_attempt_at' => $now - 1200,
                'attempt_count' => 1,
                'max_attempts' => 3,
                'requires_live_gateway' => false,
            ],
            // Step 3: also eligible -> MUST ALSO execute (proves non-short-circuiting after first match Step 2)
            [
                'step_id' => 'step_3_webhook_eligible',
                'channel' => 'webhook',
                'delay_seconds' => 0,
                'cooldown_seconds' => 300,
                'last_attempt_at' => null,
                'attempt_count' => 0,
                'max_attempts' => 3,
                'requires_live_gateway' => false,
            ],
            // Step 4: eligible and requires live gateway -> executes normally, queued_degraded_fallback in degraded mode
            [
                'step_id' => 'step_4_card_retry',
                'channel' => 'card_retry',
                'delay_seconds' => 0,
                'cooldown_seconds' => 1800,
                'last_attempt_at' => null,
                'attempt_count' => 0,
                'max_attempts' => 3,
                'requires_live_gateway' => true,
            ],
        ];

        // Normal mode execution
        $normalReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_dunning_001',
            'customer_id' => 'cust_dunning_001',
            'current_time_epoch' => $now,
            'overdue_seconds' => 7200,
            'dunning_steps' => $steps,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_dunning_normal',
        ]);

        $normalRes = $this->controller->execute($normalReq);
        $this->assertSame(201, $normalRes->getStatusCode());
        $normalBody = $normalRes->getData(true);
        $this->assertIsArray($normalBody);

        $normalDunning = $normalBody['data']['result']['dunning'];
        $this->assertSame(4, $normalDunning['evaluated_count']);
        $this->assertSame(['step_1_email_cooldown'], $normalDunning['cooldown_skipped_step_ids']);
        $this->assertSame(
            ['step_2_sms_eligible', 'step_3_webhook_eligible', 'step_4_card_retry'],
            $normalDunning['executed_step_ids']
        );
        $this->assertTrue($normalDunning['non_short_circuiting']);
        $this->assertTrue($normalDunning['cooldown_enforced_in_degraded_mode']);

        // Activate degraded mode for tenant_a ONLY and verify cooldown is STILL enforced!
        $this->resilienceGuard->setTenantDegraded('tenant_a', true);

        $degradedReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_dunning_001',
            'customer_id' => 'cust_dunning_001',
            'current_time_epoch' => $now,
            'overdue_seconds' => 7200,
            'dunning_steps' => $steps,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_dunning_degraded',
        ]);

        $degradedRes = $this->controller->execute($degradedReq);
        $this->assertSame(201, $degradedRes->getStatusCode());
        $degradedBody = $degradedRes->getData(true);
        $this->assertIsArray($degradedBody);

        $this->assertTrue($degradedBody['data']['degraded_fallback_used']);
        $this->assertSame('degraded_completed', $degradedBody['data']['status']);

        $degradedDunning = $degradedBody['data']['result']['dunning'];
        // Cooldown MUST still skip step_1_email_cooldown in degraded mode
        $this->assertSame(['step_1_email_cooldown'], $degradedDunning['cooldown_skipped_step_ids']);
        // Non-short-circuiting MUST still execute step_2 and step_3
        $this->assertSame(['step_2_sms_eligible', 'step_3_webhook_eligible'], $degradedDunning['executed_step_ids']);
        // Live gateway step_4 queued for degraded fallback
        $this->assertSame(['step_4_card_retry'], $degradedDunning['queued_degraded_step_ids']);

        // Verify per-tenant isolation: tenant_b is NOT degraded
        $this->assertFalse($this->resilienceGuard->isTenantDegraded('tenant_b'));
    }

    public function testIdempotencyReplayReturns200WithoutDoubleConsumingQuota(): void
    {
        $payload = [
            'subscription_id' => 'sub_idem_001',
            'customer_id' => 'cust_idem_001',
            'quota_units' => 3,
            'dunning_steps' => [],
        ];

        $req1 = $this->makeRequest('POST', '/api/v1/r20/f03/execute', $payload, [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_replay_key_1',
        ]);
        $req2 = $this->makeRequest('POST', '/api/v1/r20/f03/execute', $payload, [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_replay_key_1',
        ]);

        $res1 = $this->controller->execute($req1);
        $res2 = $this->controller->execute($req2);

        $this->assertSame(201, $res1->getStatusCode());
        $this->assertSame(200, $res2->getStatusCode());

        $body1 = $res1->getData(true);
        $body2 = $res2->getData(true);
        $this->assertIsArray($body1);
        $this->assertIsArray($body2);

        $this->assertFalse($body1['meta']['idempotent_replay']);
        $this->assertTrue($body2['meta']['idempotent_replay']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
        $this->assertSame(3, $this->repository->getConsumedQuotaUnits('tenant_a'));
    }

    public function testOptimisticLockConflictReturns409AndValidUpdateIncrementsVersion(): void
    {
        $createReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_lock_001',
            'customer_id' => 'cust_lock_001',
            'base_balance_cents' => 2000,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_lock_001',
        ]);

        $createRes = $this->controller->execute($createReq);
        $this->assertSame(201, $createRes->getStatusCode());
        $createdBody = $createRes->getData(true);
        $this->assertIsArray($createdBody);
        $recordId = (string) $createdBody['data']['id'];

        // Valid update with expected_version = 1 -> 200 and version = 2
        $updateOkReq = $this->makeRequest('PUT', '/api/v1/r20/f03/' . $recordId, [
            'expected_version' => 1,
            'base_balance_cents' => 3500,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
        ]);

        $updateOkRes = $this->controller->update($updateOkReq, $recordId);
        $this->assertSame(200, $updateOkRes->getStatusCode());
        $updatedBody = $updateOkRes->getData(true);
        $this->assertIsArray($updatedBody);
        $this->assertSame(2, $updatedBody['data']['version']);

        // Stale update with expected_version = 1 -> 409 VERSION_CONFLICT
        $staleReq = $this->makeRequest('PUT', '/api/v1/r20/f03/' . $recordId, [
            'expected_version' => 1,
            'base_balance_cents' => 9999,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
        ]);

        $staleRes = $this->controller->update($staleReq, $recordId);
        $this->assertSame(409, $staleRes->getStatusCode());
        $staleBody = $staleRes->getData(true);
        $this->assertIsArray($staleBody);
        $this->assertSame('VERSION_CONFLICT', $staleBody['error']['code']);
    }

    public function testSoftDeletePreservesImmutableQuotaAndPreventsResurrection(): void
    {
        $createReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_del_001',
            'customer_id' => 'cust_del_001',
            'quota_units' => 4,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_del_001',
        ]);

        $createRes = $this->controller->execute($createReq);
        $this->assertSame(201, $createRes->getStatusCode());
        $createdBody = $createRes->getData(true);
        $this->assertIsArray($createdBody);
        $recordId = (string) $createdBody['data']['id'];

        $this->assertSame(4, $this->repository->getConsumedQuotaUnits('tenant_a'));

        // Soft-delete trace
        $delReq = $this->makeRequest('DELETE', '/api/v1/r20/f03/' . $recordId, [], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
        ]);
        $delRes = $this->controller->destroy($delReq, $recordId);
        $this->assertSame(200, $delRes->getStatusCode());
        $delBody = $delRes->getData(true);
        $this->assertIsArray($delBody);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame(4, $delBody['data']['consumed_quota_units']);

        // Immutable quota ledger MUST remain 4
        $this->assertSame(4, $this->repository->getConsumedQuotaUnits('tenant_a'));

        // Show after soft-delete -> 404
        $showReq = $this->makeRequest('GET', '/api/v1/r20/f03/' . $recordId, [], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_READ,
        ]);
        $this->assertSame(404, $this->controller->show($showReq, $recordId)->getStatusCode());

        // Anti-resurrection: update on soft-deleted record -> 404
        $resurrectReq = $this->makeRequest('PUT', '/api/v1/r20/f03/' . $recordId, [
            'expected_version' => 1,
            'base_balance_cents' => 500,
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
        ]);
        $resurrectRes = $this->controller->update($resurrectReq, $recordId);
        $this->assertSame(404, $resurrectRes->getStatusCode());
    }

    public function testValidationErrorsReturn400(): void
    {
        // Missing Idempotency-Key -> 400
        $missingKeyReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_val_001',
            'customer_id' => 'cust_val_001',
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
        ]);
        $missingKeyRes = $this->controller->execute($missingKeyReq);
        $this->assertSame(400, $missingKeyRes->getStatusCode());

        // Missing subscription_id -> 400
        $invalidPayloadReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'customer_id' => 'cust_val_001',
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_val_001',
        ]);
        $invalidPayloadRes = $this->controller->execute($invalidPayloadReq);
        $this->assertSame(400, $invalidPayloadRes->getStatusCode());
        $body = $invalidPayloadRes->getData(true);
        $this->assertIsArray($body);
        $this->assertSame('VALIDATION_ERROR', $body['error']['code']);
    }

    public function testUnauthenticatedAndSpoofedHeadersReturn401(): void
    {
        $spoofedReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_spoof_001',
            'customer_id' => 'cust_spoof_001',
        ], [
            'X-Tenant-Id' => 'tenant_a',
            'X-Actor-Id' => 'spoofed_admin',
            'X-Actor-Roles' => 'admin,billing:write',
            'Idempotency-Key' => 'idem_spoof_001',
        ]);

        $res = $this->controller->execute($spoofedReq);
        $this->assertSame(401, $res->getStatusCode());
        $body = $res->getData(true);
        $this->assertIsArray($body);
        $this->assertSame('UNAUTHENTICATED', $body['error']['code']);
    }

    public function testCrossTenantAndForbiddenRolesReturn403(): void
    {
        // Forbidden role: billing:read cannot call mutating execute() -> 403
        $readOnlyExecuteReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_rbac_001',
            'customer_id' => 'cust_rbac_001',
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_READ,
            'Idempotency-Key' => 'idem_rbac_001',
        ]);
        $this->assertSame(403, $this->controller->execute($readOnlyExecuteReq)->getStatusCode());

        // Forbidden role: viewer cannot call index() -> 403
        $viewerIndexReq = $this->makeRequest('GET', '/api/v1/r20/f03', [], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_FORBIDDEN,
        ]);
        $this->assertSame(403, $this->controller->index($viewerIndexReq)->getStatusCode());

        // Cross-tenant header mismatch -> 403
        $crossTenantHeaderReq = $this->makeRequest('GET', '/api/v1/r20/f03', [], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_READ,
            'X-Tenant-Id' => 'tenant_b',
        ]);
        $this->assertSame(403, $this->controller->index($crossTenantHeaderReq)->getStatusCode());

        // Cross-tenant record isolation: tenant_a creates, tenant_b cannot read it -> 404
        $createReq = $this->makeRequest('POST', '/api/v1/r20/f03/execute', [
            'subscription_id' => 'sub_iso_001',
            'customer_id' => 'cust_iso_001',
        ], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
            'Idempotency-Key' => 'idem_iso_001',
        ]);
        $createRes = $this->controller->execute($createReq);
        $this->assertSame(201, $createRes->getStatusCode());
        $createdBody = $createRes->getData(true);
        $this->assertIsArray($createdBody);
        $recordId = (string) $createdBody['data']['id'];

        // tenant_a reader CAN read it -> 200
        $tenantAReadReq = $this->makeRequest('GET', '/api/v1/r20/f03/' . $recordId, [], [
            'X-API-TOKEN' => self::TOKEN_TENANT_A_READ,
        ]);
        $this->assertSame(200, $this->controller->show($tenantAReadReq, $recordId)->getStatusCode());

        // tenant_b writer CANNOT read tenant_a's record -> 404
        $tenantBReadReq = $this->makeRequest('GET', '/api/v1/r20/f03/' . $recordId, [], [
            'X-API-TOKEN' => self::TOKEN_TENANT_B_WRITE,
        ]);
        $this->assertSame(404, $this->controller->show($tenantBReadReq, $recordId)->getStatusCode());
    }

    public function testPerTenantRateLimiterReturns429(): void
    {
        $tightGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 2,
        );
        $tightService = new F03RecurringDunningService(
            repository: $this->repository,
            resilienceGuard: $tightGuard,
            signingSecret: self::SIGNING_SECRET,
        );
        $tightController = new F03RecurringDunningController(
            authGuard: new InvoiseAuthGuard(),
            service: $tightService,
        );

        $req1 = $this->makeRequest('GET', '/api/v1/r20/f03', [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]);
        $req2 = $this->makeRequest('GET', '/api/v1/r20/f03', [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]);
        $req3 = $this->makeRequest('GET', '/api/v1/r20/f03', [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]);

        $this->assertSame(200, $tightController->index($req1)->getStatusCode());
        $this->assertSame(200, $tightController->index($req2)->getStatusCode());

        $res3 = $tightController->index($req3);
        $this->assertSame(429, $res3->getStatusCode());
        $body3 = $res3->getData(true);
        $this->assertIsArray($body3);
        $this->assertSame('RATE_LIMITED', $body3['error']['code']);
        $this->assertTrue($body3['error']['retryable']);

        // Per-tenant isolation: tenant_b is NOT rate-limited by tenant_a's exhaustion
        $tenantBReq = $this->makeRequest('GET', '/api/v1/r20/f03', [], ['X-API-TOKEN' => self::TOKEN_TENANT_B_WRITE]);
        $this->assertSame(200, $tightController->index($tenantBReq)->getStatusCode());
    }

    /**
     * @param  array<int, string>  $roles
     */
    private function seedApiKey(string $id, string $tenantId, string $actorId, string $rawToken, array $roles): void
    {
        InvoiseApiKey::query()->create([
            'id' => $id,
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'key_name' => $id,
            'token_hash' => InvoiseCrypto::sha256Hex($rawToken),
            'roles_json' => $roles,
            'is_revoked' => false,
            'expires_at' => null,
            'last_used_at' => null,
        ]);
    }

    /**
     * @param  array<string, mixed>  $params
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, string $uri, array $params = [], array $headers = []): Request
    {
        $request = Request::create($uri, $method, $params);
        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return $request;
    }
}
