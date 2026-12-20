<?php

declare(strict_types=1);

namespace Tests\Production\Batch9;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Controllers\F44Asc606RevRecController;
use App\Production\Batch9\Repositories\F44Asc606RevRecRepository;
use App\Production\Batch9\Services\F44Asc606RevRecService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F44Asc606RevRecTest extends TestCase
{
    private Capsule $capsule;
    private F44Asc606RevRecController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f44_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f44_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f44_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch9-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('r', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $app = new Application();
        $app->instance('db', $this->capsule->getDatabaseManager());
        $app->instance('db.schema', $this->capsule->schema());
        Facade::setFacadeApplication($app);
        Facade::clearResolvedInstances();

        $apiKeysMigration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000001_create_invoise_api_keys_table.php';
        $apiKeysMigration->up();
        $batch1Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000101_create_prod_batch1_tables.php';
        $batch1Migration->up();
        $batch9Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000901_create_prod_batch9_tables.php';
        $batch9Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f44_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f44_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f44_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F44Asc606RevRecService(new F44Asc606RevRecRepository(), $this->resilience);
        $this->controller = new F44Asc606RevRecController(new InvoiseAuthGuard(), $service);
    }

    protected function tearDown(): void
    {
        putenv('INVOISE_SIGNING_SECRET');
        putenv('INVOISE_ENCRYPTION_KEY');
        Facade::clearResolvedInstances();
        parent::tearDown();
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'internal.core.v1',
            'contract_id' => 'CTR-2026-0044',
            'accounting_standard' => 'ASC_606',
            'currency' => 'USD',
            'total_transaction_price_cents' => 10000,
            'elapsed_days' => 30,
            'obligations' => [
                [
                    'obligation_id' => 'OB-1',
                    'name' => 'Annual SaaS License',
                    'ssp_cents' => 10000,
                    'recognition_type' => 'ratable',
                    'service_days' => 100,
                ],
                [
                    'obligation_id' => 'OB-2',
                    'name' => 'Implementation Setup',
                    'ssp_cents' => 10000,
                    'recognition_type' => 'point_in_time',
                    'service_days' => 1,
                ],
                [
                    'obligation_id' => 'OB-3',
                    'name' => 'Premier Support',
                    'ssp_cents' => 10000,
                    'recognition_type' => 'ratable',
                    'service_days' => 100,
                ],
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, string $uri, array $body = [], array $headers = []): Request
    {
        $request = Request::create($uri, $method, $body);
        foreach ($headers as $k => $v) {
            $request->headers->set($k, $v);
        }

        return $request;
    }

    public function test_execute_allocates_ssp_exact_cents_builds_balanced_journal_entries_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('revrec_posted', $body1['data']['status']);
        $this->assertSame(F44Asc606RevRecService::EVENT_TYPE, $body1['event']['type']);

        /** @var array<string, mixed> $result */
        $result = $body1['data']['result'];
        $this->assertTrue($result['allocation_conserved']);
        $this->assertTrue($result['gl_posted']);
        $this->assertFalse($result['preview_only']);
        $this->assertSame(10000, $result['total_allocated_cents']);

        // 10000 / 3 equal SSPs => largest remainder assigns 3334, 3333, 3333
        $obligations = $result['obligations'];
        $this->assertSame(3334, $obligations[0]['allocated_cents']);
        $this->assertSame(3333, $obligations[1]['allocated_cents']);
        $this->assertSame(3333, $obligations[2]['allocated_cents']);

        // OB-1 (ratable, 30/100 of 3334) = floor(1000.2) = 1000
        $this->assertSame(1000, $obligations[0]['recognized_cents']);
        $this->assertSame(2334, $obligations[0]['deferred_cents']);
        // OB-2 (point_in_time, elapsed 30 >= 1) = 3333
        $this->assertSame(3333, $obligations[1]['recognized_cents']);
        $this->assertSame(0, $obligations[1]['deferred_cents']);
        // OB-3 (ratable, 30/100 of 3333) = floor(999.9) = 999
        $this->assertSame(999, $obligations[2]['recognized_cents']);
        $this->assertSame(2334, $obligations[2]['deferred_cents']);

        $this->assertSame(5332, $result['total_recognized_cents']);
        $this->assertSame(4668, $result['total_deferred_cents']);
        $this->assertSame(10000, $result['total_recognized_cents'] + $result['total_deferred_cents']);

        // Balanced double-entry journal lines (DR 2100 / CR 4000)
        $this->assertTrue($result['journal_entries']['balanced']);
        $this->assertSame(5332, $result['journal_entries']['total_debit_cents']);
        $this->assertSame(5332, $result['journal_entries']['total_credit_cents']);
        $this->assertSame(6, count($result['journal_entries']['lines']));
        $this->assertSame(64, strlen((string) $result['revrec_audit_sha256']));

        // Idempotent replay
        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_ifrs_15_zero_elapsed_days_defers_all_revenue_with_balanced_journals(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload([
            'accounting_standard' => 'IFRS_15',
            'currency' => 'EUR',
            'elapsed_days' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-ifrs15-zero',
        ]));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $result = $body['data']['result'];
        $this->assertSame('IFRS_15', $result['accounting_standard']);
        $this->assertSame('EUR', $result['currency']);
        $this->assertSame(0, $result['total_recognized_cents']);
        $this->assertSame(10000, $result['total_deferred_cents']);
        $this->assertTrue($result['journal_entries']['balanced']);
        $this->assertSame(0, $result['journal_entries']['total_debit_cents']);
        $this->assertSame(0, $result['journal_entries']['total_credit_cents']);
    }

    public function test_rejects_invalid_standard_zero_ssp_and_invalid_obligations(): void
    {
        $badStandard = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload([
            'accounting_standard' => 'GAAP_LEGACY',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-bad-std',
        ]));
        $this->assertSame(400, $badStandard->getStatusCode());

        $zeroSsp = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload([
            'obligations' => [
                [
                    'obligation_id' => 'OB-ZERO',
                    'name' => 'Free Addon',
                    'ssp_cents' => 0,
                    'recognition_type' => 'ratable',
                    'service_days' => 30,
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-zero-ssp',
        ]));
        $this->assertSame(400, $zeroSsp->getStatusCode());

        $emptyObs = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload([
            'obligations' => [],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-empty-obs',
        ]));
        $this->assertSame(400, $emptyObs->getStatusCode());

        $badRecType = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload([
            'obligations' => [
                [
                    'obligation_id' => 'OB-BAD-TYPE',
                    'name' => 'Milestone',
                    'ssp_cents' => 5000,
                    'recognition_type' => 'percentage_of_completion',
                    'service_days' => 30,
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-bad-type',
        ]));
        $this->assertSame(400, $badRecType->getStatusCode());
    }

    public function test_optimistic_locking_and_cross_tenant_idor_isolation(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/asc606-revrec/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/asc606-revrec/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/asc606-revrec/' . $id, $this->validPayload([
            'expected_version' => 1,
            'elapsed_days' => 100,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(10000, $updated['data']['result']['total_recognized_cents']);
        $this->assertSame(0, $updated['data']['result']['total_deferred_cents']);

        $listBeta = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/asc606-revrec?limit=20', [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]));
        $this->assertSame(200, $listBeta->getStatusCode());
        /** @var array<string, mixed> $betaBody */
        $betaBody = json_decode((string) $listBeta->getContent(), true);
        $this->assertSame(0, $betaBody['count']);
    }

    public function test_delete_soft_deletes_without_quota_ledger_refund_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-delete',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/asc606-revrec/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDelGet = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/asc606-revrec/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelGet->getStatusCode());

        $afterDelPut = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/asc606-revrec/' . $id, $this->validPayload([
            'expected_version' => 1,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelPut->getStatusCode());
    }

    public function test_degraded_fallback_produces_cpa_preview_without_gl_posting(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f44-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_cpa_preview', $body['data']['status']);
        $this->assertFalse($body['data']['result']['gl_posted']);
        $this->assertTrue($body['data']['result']['preview_only']);
    }

    public function test_auth_guard_fails_closed_for_unauthenticated_and_insufficient_scope(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/asc606-revrec', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
