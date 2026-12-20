<?php

declare(strict_types=1);

namespace Tests\Production\Batch2;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Controllers\F09RebacIsolationController;
use App\Production\Batch2\Repositories\F09RebacIsolationRepository;
use App\Production\Batch2\Services\F09RebacIsolationService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F09RebacIsolationTest extends TestCase
{
    private const ENDPOINT = '/api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation';
    private const SIGNING_SECRET = 'batch2-f09-rebac-signing-secret-32-bytes!';

    private Capsule $capsule;
    private F09RebacIsolationController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaWriteToken = 'inv_f09_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f09_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f09_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $this->capsule->schema()->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64)->index();
            $table->string('actor_id', 64);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $this->capsule->schema()->create('invoise_rj_reliability_incidents_f09', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48);
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('deleted_at')->nullable();
            $table->timestamps();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $this->capsule->schema()->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_f09_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha ReBAC Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['rebac:write', 'rebac:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f09_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha ReBAC Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['rebac:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f09_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta ReBAC Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['rebac:write', 'rebac:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $repo = new F09RebacIsolationRepository();
        $service = new F09RebacIsolationService($repo, $this->resilience);
        $this->controller = new F09RebacIsolationController(new InvoiseAuthGuard(), $service);
    }

    public function test_transitive_rebac_evaluation_full_crud_idempotency_optimistic_lock_and_immutable_quota(): void
    {
        $payload = [
            'contract_schema' => 'contracts.auth.rebac.grpc.v1',
            'subject' => 'user:alice',
            'relation' => 'approve',
            'object' => 'invoice:inv_100',
            'max_depth' => 4,
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'member', 'object' => 'group:billing_ops', 'tenant_id' => 'tenant_alpha'],
                ['subject' => 'group:billing_ops', 'relation' => 'member', 'object' => 'group:finance_admins', 'tenant_id' => 'tenant_alpha'],
                ['subject' => 'group:finance_admins', 'relation' => 'approve', 'object' => 'invoice:inv_100', 'tenant_id' => 'tenant_alpha'],
            ],
        ];

        $req = Request::create(self::ENDPOINT, 'POST', $payload);
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f09-001');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('R20-F09', $body['feature_id']);
        self::assertFalse($body['replayed']);
        self::assertTrue($body['data']['result']['allowed']);
        self::assertSame('allow', $body['data']['result']['decision']);
        self::assertSame(2, $body['data']['result']['traversal_depth']);
        self::assertSame(
            ['user:alice', 'member->group:billing_ops', 'member->group:finance_admins', 'approve->invoice:inv_100'],
            $body['data']['result']['matched_path'],
        );
        self::assertSame('com.meridian.r20.r22_authzed_rebac_tenant_isolation.v1', $body['event']['type']);
        self::assertSame(self::ENDPOINT, $body['event']['source']);
        self::assertSame(64, strlen((string) $body['data']['result']['outbox_replay']['outbox_checksum']));
        self::assertSame(1, $body['quota_units_consumed']);

        $recordId = (string) $body['data']['id'];

        // Idempotent replay returns 200 without duplicating quota
        $replay = $this->controller->execute($req);
        self::assertSame(200, $replay->getStatusCode());
        self::assertStringContainsString('no-store', (string) $replay->headers->get('Cache-Control'));
        $replayBody = json_decode((string) $replay->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($replayBody['replayed']);
        self::assertSame($recordId, $replayBody['data']['id']);
        self::assertSame(1, $replayBody['quota_units_consumed']);

        // List & Get succeed for read-only role
        $listReq = Request::create(self::ENDPOINT . '?limit=10', 'GET');
        $listReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $listResp = $this->controller->index($listReq);
        self::assertSame(200, $listResp->getStatusCode());
        $listBody = json_decode((string) $listResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertCount(1, $listBody['data']);

        $showReq = Request::create(self::ENDPOINT . '/' . $recordId, 'GET');
        $showReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $showResp = $this->controller->show($showReq, $recordId);
        self::assertSame(200, $showResp->getStatusCode());

        // Optimistic lock update succeeds with expected_version=1 (revoking tuple -> deny)
        $updReq = Request::create(self::ENDPOINT . '/' . $recordId, 'PUT', array_merge($payload, [
            'expected_version' => 1,
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'member', 'object' => 'group:billing_ops', 'tenant_id' => 'tenant_alpha'],
            ],
        ]));
        $updReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $updResp = $this->controller->update($updReq, $recordId);
        self::assertSame(200, $updResp->getStatusCode());
        $updBody = json_decode((string) $updResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $updBody['data']['version']);
        self::assertFalse($updBody['data']['result']['allowed']);
        self::assertSame('deny', $updBody['data']['result']['decision']);

        // Stale expected_version=1 fails closed with 409 VERSION_CONFLICT
        $staleResp = $this->controller->update($updReq, $recordId);
        self::assertSame(409, $staleResp->getStatusCode());
        $staleBody = json_decode((string) $staleResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('VERSION_CONFLICT', $staleBody['error']['code']);

        // Soft-delete preserves immutable quota ledger (still 1) and prevents resurrection (404 on update & get)
        $delReq = Request::create(self::ENDPOINT . '/' . $recordId, 'DELETE');
        $delReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $delResp = $this->controller->destroy($delReq, $recordId);
        self::assertSame(200, $delResp->getStatusCode());
        $delBody = json_decode((string) $delResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($delBody['deleted']);
        self::assertSame(1, $delBody['quota_units_consumed']);

        self::assertSame(404, $this->controller->show($showReq, $recordId)->getStatusCode());

        $resurrectReq = Request::create(self::ENDPOINT . '/' . $recordId, 'PUT', array_merge($payload, ['expected_version' => 2]));
        $resurrectReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(404, $this->controller->update($resurrectReq, $recordId)->getStatusCode());
    }

    public function test_bounded_depth_enforces_limit_on_deep_group_chains(): void
    {
        $tuples = [
            ['subject' => 'user:bob', 'relation' => 'member', 'object' => 'group:l1', 'tenant_id' => 'tenant_alpha'],
            ['subject' => 'group:l1', 'relation' => 'member', 'object' => 'group:l2', 'tenant_id' => 'tenant_alpha'],
            ['subject' => 'group:l2', 'relation' => 'member', 'object' => 'group:l3', 'tenant_id' => 'tenant_alpha'],
            ['subject' => 'group:l3', 'relation' => 'read', 'object' => 'ledger:q4', 'tenant_id' => 'tenant_alpha'],
        ];

        $shallowReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:bob',
            'relation' => 'read',
            'object' => 'ledger:q4',
            'max_depth' => 2,
            'tuples' => $tuples,
        ]);
        $shallowReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $shallowReq->headers->set('Idempotency-Key', 'idem-depth-2');

        $shallowResp = $this->controller->execute($shallowReq);
        self::assertSame(201, $shallowResp->getStatusCode());
        $shallowBody = json_decode((string) $shallowResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($shallowBody['data']['result']['allowed']);
        self::assertSame('deny', $shallowBody['data']['result']['decision']);
        self::assertTrue($shallowBody['data']['result']['depth_limit_exceeded']);

        $deepReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:bob',
            'relation' => 'read',
            'object' => 'ledger:q4',
            'max_depth' => 3,
            'tuples' => $tuples,
        ]);
        $deepReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $deepReq->headers->set('Idempotency-Key', 'idem-depth-3');

        $deepResp = $this->controller->execute($deepReq);
        self::assertSame(201, $deepResp->getStatusCode());
        $deepBody = json_decode((string) $deepResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($deepBody['data']['result']['allowed']);
        self::assertSame(3, $deepBody['data']['result']['traversal_depth']);
    }

    public function test_rejects_cyclic_tuple_graph_with_400(): void
    {
        $cyclicReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'approve',
            'object' => 'invoice:inv_cycle',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'member', 'object' => 'group:a', 'tenant_id' => 'tenant_alpha'],
                ['subject' => 'group:a', 'relation' => 'member', 'object' => 'group:b', 'tenant_id' => 'tenant_alpha'],
                ['subject' => 'group:b', 'relation' => 'member', 'object' => 'group:a', 'tenant_id' => 'tenant_alpha'],
            ],
        ]);
        $cyclicReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $cyclicReq->headers->set('Idempotency-Key', 'idem-cycle-1');

        $resp = $this->controller->execute($cyclicReq);
        self::assertSame(400, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CYCLIC_GRAPH_REJECTED', $body['error']['code']);
    }

    public function test_rejects_cross_tenant_idor_tuples_and_cross_tenant_record_access(): void
    {
        // Cross-tenant tuple inside tenant_alpha request must fail closed with 403 CROSS_TENANT_IDOR_REJECTED
        $idorReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'approve',
            'object' => 'invoice:inv_999',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'approve', 'object' => 'invoice:inv_999', 'tenant_id' => 'tenant_beta'],
            ],
        ]);
        $idorReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $idorReq->headers->set('Idempotency-Key', 'idem-idor-1');

        $idorResp = $this->controller->execute($idorReq);
        self::assertSame(403, $idorResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $idorResp->headers->get('Cache-Control'));
        $idorBody = json_decode((string) $idorResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CROSS_TENANT_IDOR_REJECTED', $idorBody['error']['code']);

        // Create a legitimate record in tenant_alpha and verify tenant_beta cannot read, update, or delete it
        $validReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_alpha_only',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'view', 'object' => 'invoice:inv_alpha_only', 'tenant_id' => 'tenant_alpha'],
            ],
        ]);
        $validReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $validReq->headers->set('Idempotency-Key', 'idem-alpha-only');
        $created = json_decode((string) $this->controller->execute($validReq)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $alphaRecordId = (string) $created['data']['id'];

        $betaShow = Request::create(self::ENDPOINT . '/' . $alphaRecordId, 'GET');
        $betaShow->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->show($betaShow, $alphaRecordId)->getStatusCode());

        $betaDel = Request::create(self::ENDPOINT . '/' . $alphaRecordId, 'DELETE');
        $betaDel->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->destroy($betaDel, $alphaRecordId)->getStatusCode());
    }

    public function test_ses2_fail_closed_degraded_fallback_never_grants_access_and_isolates_tenants(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'admin',
            'object' => 'tenant:alpha_vault',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'admin', 'object' => 'tenant:alpha_vault', 'tenant_id' => 'tenant_alpha'],
            ],
        ]);
        $alphaReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $alphaReq->headers->set('Idempotency-Key', 'idem-deg-alpha');

        $alphaResp = $this->controller->execute($alphaReq);
        self::assertSame(201, $alphaResp->getStatusCode());
        $alphaBody = json_decode((string) $alphaResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($alphaBody['data']['result']['allowed']);
        self::assertSame('deny_fail_closed', $alphaBody['data']['result']['decision']);
        self::assertTrue($alphaBody['data']['degraded_fallback_used']);
        self::assertTrue($alphaBody['data']['result']['degraded_fallback_used']);
        self::assertSame('completed_degraded', $alphaBody['data']['status']);

        // tenant_beta is NOT degraded and must evaluate normally (strict per-tenant isolation)
        $betaReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:bob',
            'relation' => 'admin',
            'object' => 'tenant:beta_vault',
            'tuples' => [
                ['subject' => 'user:bob', 'relation' => 'admin', 'object' => 'tenant:beta_vault', 'tenant_id' => 'tenant_beta'],
            ],
        ]);
        $betaReq->headers->set('X-API-TOKEN', $this->betaWriteToken);
        $betaReq->headers->set('Idempotency-Key', 'idem-deg-beta');

        $betaResp = $this->controller->execute($betaReq);
        self::assertSame(201, $betaResp->getStatusCode());
        $betaBody = json_decode((string) $betaResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($betaBody['data']['result']['allowed']);
        self::assertSame('allow', $betaBody['data']['result']['decision']);
        self::assertFalse($betaBody['data']['degraded_fallback_used']);
    }

    public function test_sliding_window_circuit_breaker_trips_fail_closed_at_five_failures(): void
    {
        for ($i = 0; $i < 4; $i++) {
            $this->resilience->recordTenantFailure('tenant_alpha');
        }

        $beforeTripReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_cb_1',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'view', 'object' => 'invoice:inv_cb_1', 'tenant_id' => 'tenant_alpha'],
            ],
        ]);
        $beforeTripReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $beforeTripReq->headers->set('Idempotency-Key', 'idem-cb-before');
        $beforeBody = json_decode((string) $this->controller->execute($beforeTripReq)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($beforeBody['data']['result']['allowed']);
        self::assertFalse($beforeBody['data']['degraded_fallback_used']);

        // 5th failure within 30s window opens circuit breaker -> fail-closed
        $this->resilience->recordTenantFailure('tenant_alpha');

        $afterTripReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_cb_2',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'view', 'object' => 'invoice:inv_cb_2', 'tenant_id' => 'tenant_alpha'],
            ],
        ]);
        $afterTripReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $afterTripReq->headers->set('Idempotency-Key', 'idem-cb-after');
        $afterBody = json_decode((string) $this->controller->execute($afterTripReq)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($afterBody['data']['result']['allowed']);
        self::assertSame('deny_fail_closed', $afterBody['data']['result']['decision']);
        self::assertTrue($afterBody['data']['degraded_fallback_used']);
    }

    public function test_rejects_own19_contract_schema_violations_and_invalid_inputs(): void
    {
        $badSchemaReq = Request::create(self::ENDPOINT, 'POST', [
            'contract_schema' => 'contracts.auth.legacy.v0',
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_1',
            'tuples' => [],
        ]);
        $badSchemaReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badSchemaReq->headers->set('Idempotency-Key', 'idem-bad-schema');

        $badSchemaResp = $this->controller->execute($badSchemaReq);
        self::assertSame(400, $badSchemaResp->getStatusCode());
        $badSchemaBody = json_decode((string) $badSchemaResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CONTRACT_SCHEMA_VIOLATION', $badSchemaBody['error']['code']);

        $badSubjectReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'invalid_without_colon',
            'relation' => 'view',
            'object' => 'invoice:inv_1',
            'tuples' => [],
        ]);
        $badSubjectReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badSubjectReq->headers->set('Idempotency-Key', 'idem-bad-subject');
        self::assertSame(400, $this->controller->execute($badSubjectReq)->getStatusCode());

        $missingIdemReq = Request::create(self::ENDPOINT, 'POST', [
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_1',
            'tuples' => [],
        ]);
        $missingIdemReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(400, $this->controller->execute($missingIdemReq)->getStatusCode());

        $badVersionReq = Request::create(self::ENDPOINT . '/f09_missing', 'PUT', [
            'expected_version' => 0,
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_1',
            'tuples' => [],
        ]);
        $badVersionReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(400, $this->controller->update($badVersionReq, 'f09_missing')->getStatusCode());
    }

    public function test_fail_closed_auth_401_403_and_rate_limit_429(): void
    {
        // 401 on spoofed headers without valid token
        $spoofed = Request::create(self::ENDPOINT, 'POST', []);
        $spoofed->headers->set('X-Tenant-Id', 'tenant_alpha');
        $spoofed->headers->set('X-Actor-Roles', 'admin');
        $spoofedResp = $this->controller->execute($spoofed);
        self::assertSame(401, $spoofedResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $spoofedResp->headers->get('Cache-Control'));

        // 403 on read-only role attempting write
        $forbidden = Request::create(self::ENDPOINT, 'POST', []);
        $forbidden->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $forbiddenResp = $this->controller->execute($forbidden);
        self::assertSame(403, $forbiddenResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $forbiddenResp->headers->get('Cache-Control'));

        // 403 on cross-tenant header mismatch
        $crossTenant = Request::create(self::ENDPOINT, 'GET');
        $crossTenant->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $crossTenant->headers->set('X-Tenant-Id', 'tenant_beta');
        self::assertSame(403, $this->controller->index($crossTenant)->getStatusCode());

        // 429 rate limit with tight token bucket
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightCtrl = new F09RebacIsolationController(
            new InvoiseAuthGuard(),
            new F09RebacIsolationService(new F09RebacIsolationRepository(), $tightGuard),
        );

        $payload = [
            'subject' => 'user:alice',
            'relation' => 'view',
            'object' => 'invoice:inv_rl',
            'tuples' => [],
        ];

        $r1 = Request::create(self::ENDPOINT, 'POST', $payload);
        $r1->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r1->headers->set('Idempotency-Key', 'idem-rl-1');
        self::assertSame(201, $tightCtrl->execute($r1)->getStatusCode());

        $r2 = Request::create(self::ENDPOINT, 'POST', $payload);
        $r2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r2->headers->set('Idempotency-Key', 'idem-rl-2');
        $r2Resp = $tightCtrl->execute($r2);
        self::assertSame(429, $r2Resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $r2Resp->headers->get('Cache-Control'));
    }

    public function test_deterministic_transactional_outbox_replay_checksum_and_monotonic_sequence(): void
    {
        $payload = [
            'subject' => 'user:alice',
            'relation' => 'approve',
            'object' => 'invoice:inv_outbox',
            'tuples' => [
                ['subject' => 'user:alice', 'relation' => 'approve', 'object' => 'invoice:inv_outbox', 'tenant_id' => 'tenant_alpha'],
            ],
        ];

        $req1 = Request::create(self::ENDPOINT, 'POST', $payload);
        $req1->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req1->headers->set('Idempotency-Key', 'idem-obx-1');
        $body1 = json_decode((string) $this->controller->execute($req1)->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $req2 = Request::create(self::ENDPOINT, 'POST', $payload);
        $req2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req2->headers->set('Idempotency-Key', 'idem-obx-2');
        $body2 = json_decode((string) $this->controller->execute($req2)->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $outbox1 = $body1['data']['result']['outbox_replay'];
        $outbox2 = $body2['data']['result']['outbox_replay'];

        self::assertSame(1, $outbox1['replay_sequence']);
        self::assertSame(2, $outbox2['replay_sequence']);

        $expectedChecksum1 = F09RebacIsolationService::computeOutboxChecksum([
            'contract_id' => F09RebacIsolationService::CONTRACT_ID,
            'contract_schema' => F09RebacIsolationService::CONTRACT_SCHEMA,
            'event_type' => F09RebacIsolationService::EVENT_TYPE,
            'tenant_id' => 'tenant_alpha',
            'record_id' => $body1['data']['id'],
            'replay_sequence' => 1,
            'subject' => 'user:alice',
            'relation' => 'approve',
            'object' => 'invoice:inv_outbox',
            'allowed' => true,
            'decision' => 'allow',
            'degraded_fallback_used' => false,
        ], self::SIGNING_SECRET);

        self::assertSame($expectedChecksum1, $outbox1['outbox_checksum']);
        self::assertNotSame($outbox1['outbox_checksum'], $outbox2['outbox_checksum']);
    }
}
