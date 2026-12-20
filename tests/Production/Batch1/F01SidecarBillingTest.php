<?php

declare(strict_types=1);

namespace Tests\Production\Batch1;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Controllers\F01SidecarBillingController;
use App\Production\Batch1\Repositories\F01SidecarBillingRepository;
use App\Production\Batch1\Services\F01SidecarBillingService;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F01SidecarBillingTest extends TestCase
{
    private Capsule $capsule;
    private F01SidecarBillingController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaWriteToken = 'inv_f01_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f01_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f01_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch1-production-signing-secret-32-bytes!');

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

        $this->capsule->schema()->create('invoise_rj_core_f01_state_f01', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 64);
            $table->string('idempotency_key', 128);
            $table->string('status', 32)->default('completed');
            $table->unsignedInteger('version')->default(1);
            $table->json('payload_json');
            $table->json('result_json');
            $table->string('audit_checksum', 64);
            $table->string('event_type', 128);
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
            'id' => 'key_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $repo = new F01SidecarBillingRepository();
        $service = new F01SidecarBillingService($repo, $this->resilience);
        $this->controller = new F01SidecarBillingController(new InvoiseAuthGuard(), $service);
    }

    public function test_full_crud_lifecycle_idempotency_optimistic_lock_and_immutable_quota(): void
    {
        $payload = [
            'customer_id' => 'cust_acme_001',
            'currency' => 'USD',
            'meter_events' => [
                ['metric' => 'api_calls', 'quantity' => 1000, 'unit_price_cents' => 2],
                ['metric' => 'storage_gb', 'quantity' => 50, 'unit_price_cents' => 10],
            ],
            'pipeline_dag' => ['ingest' => ['rate'], 'rate' => ['seal'], 'seal' => []],
        ];

        $req = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', $payload);
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f01-001');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($body['replayed']);
        self::assertSame(2500, $body['data']['result']['total_amount_cents']);
        self::assertSame(64, strlen($body['data']['audit_checksum']));
        self::assertSame('com.meridian.r20.ts_billing_metering_sidecar_api.v1', $body['event']['type']);
        self::assertSame(2, $body['quota_units_consumed']);

        $recordId = (string) $body['data']['id'];

        // Idempotent replay returns 200 without duplicating quota
        $replay = $this->controller->execute($req);
        self::assertSame(200, $replay->getStatusCode());
        $replayBody = json_decode((string) $replay->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($replayBody['replayed']);
        self::assertSame($recordId, $replayBody['data']['id']);
        self::assertSame(2, $replayBody['quota_units_consumed']);

        // Optimistic lock update succeeds with expected_version=1
        $updReq = Request::create('/api/v2/invoise_rj/billing-sidecar/' . $recordId, 'PUT', array_merge($payload, [
            'expected_version' => 1,
            'meter_events' => [['metric' => 'api_calls', 'quantity' => 2000, 'unit_price_cents' => 2]],
        ]));
        $updReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $updResp = $this->controller->update($updReq, $recordId);
        self::assertSame(200, $updResp->getStatusCode());
        $updBody = json_decode((string) $updResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $updBody['data']['version']);
        self::assertSame(4000, $updBody['data']['result']['total_amount_cents']);

        // Stale expected_version=1 fails closed with 409 VERSION_CONFLICT
        $staleResp = $this->controller->update($updReq, $recordId);
        self::assertSame(409, $staleResp->getStatusCode());

        // SSE stream returns text/event-stream with progress frames
        $sseReq = Request::create('/api/v2/invoise_rj/billing-sidecar/' . $recordId . '/stream', 'GET');
        $sseReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $sseResp = $this->controller->stream($sseReq, $recordId);
        self::assertSame(200, $sseResp->getStatusCode());
        self::assertSame('text/event-stream', $sseResp->headers->get('Content-Type'));

        // Soft-delete preserves immutable quota ledger (still 2) and prevents resurrection (404 on update)
        $delReq = Request::create('/api/v2/invoise_rj/billing-sidecar/' . $recordId, 'DELETE');
        $delReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $delResp = $this->controller->destroy($delReq, $recordId);
        self::assertSame(200, $delResp->getStatusCode());
        $delBody = json_decode((string) $delResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $delBody['quota_units_consumed']);

        $resurrectReq = Request::create('/api/v2/invoise_rj/billing-sidecar/' . $recordId, 'PUT', array_merge($payload, ['expected_version' => 2]));
        $resurrectReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(404, $this->controller->update($resurrectReq, $recordId)->getStatusCode());
    }

    public function test_rejects_cyclic_dag_spoofed_headers_cross_tenant_and_forbidden_role(): void
    {
        // 401 on spoofed headers without real credential
        $spoofed = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', []);
        $spoofed->headers->set('X-Tenant-Id', 'tenant_alpha');
        $spoofed->headers->set('X-Actor-Roles', 'admin');
        self::assertSame(401, $this->controller->execute($spoofed)->getStatusCode());

        // 403 on read-only role attempting write
        $forbidden = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', []);
        $forbidden->headers->set('X-API-TOKEN', $this->alphaReadToken);
        self::assertSame(403, $this->controller->execute($forbidden)->getStatusCode());

        // 403 on cross-tenant header mismatch
        $crossTenant = Request::create('/api/v2/invoise_rj/billing-sidecar', 'GET');
        $crossTenant->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $crossTenant->headers->set('X-Tenant-Id', 'tenant_beta');
        self::assertSame(403, $this->controller->index($crossTenant)->getStatusCode());

        // 400 on cyclic DAG graph (Kahn topological sort rejection)
        $cyclic = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', [
            'customer_id' => 'cust_cycle',
            'currency' => 'USD',
            'meter_events' => [['metric' => 'cpu', 'quantity' => 1, 'unit_price_cents' => 100]],
            'pipeline_dag' => ['a' => ['b'], 'b' => ['a']],
        ]);
        $cyclic->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $cyclic->headers->set('Idempotency-Key', 'idem-cycle-1');
        $cyclicResp = $this->controller->execute($cyclic);
        self::assertSame(400, $cyclicResp->getStatusCode());
        $cyclicBody = json_decode((string) $cyclicResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CYCLIC_GRAPH_REJECTED', $cyclicBody['error']['code']);
    }

    public function test_per_tenant_degraded_isolation_and_rate_limit_429(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $payload = [
            'customer_id' => 'cust_iso',
            'currency' => 'USD',
            'meter_events' => [['metric' => 'req', 'quantity' => 10, 'unit_price_cents' => 5]],
        ];

        $reqA = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', $payload);
        $reqA->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $reqA->headers->set('Idempotency-Key', 'idem-deg-a');
        $resA = json_decode((string) $this->controller->execute($reqA)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($resA['data']['degraded_fallback_used']);

        // tenant_beta is NOT degraded (strict per-tenant isolation)
        $reqB = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', $payload);
        $reqB->headers->set('X-API-TOKEN', $this->betaWriteToken);
        $reqB->headers->set('Idempotency-Key', 'idem-deg-b');
        $resB = json_decode((string) $this->controller->execute($reqB)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($resB['data']['degraded_fallback_used']);

        // 429 rate limit with tight bucket
        $tightGuard = new TenantResilienceGuard(5, 30, 1);
        $tightCtrl = new F01SidecarBillingController(
            new InvoiseAuthGuard(),
            new F01SidecarBillingService(new F01SidecarBillingRepository(), $tightGuard),
        );
        $r1 = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', $payload);
        $r1->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r1->headers->set('Idempotency-Key', 'idem-rl-1');
        self::assertSame(201, $tightCtrl->execute($r1)->getStatusCode());

        $r2 = Request::create('/api/v2/invoise_rj/billing-sidecar', 'POST', $payload);
        $r2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r2->headers->set('Idempotency-Key', 'idem-rl-2');
        self::assertSame(429, $tightCtrl->execute($r2)->getStatusCode());
    }
}
