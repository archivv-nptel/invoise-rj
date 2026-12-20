<?php

declare(strict_types=1);

namespace Tests\Production\Batch9;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Controllers\F43RampedContractsController;
use App\Production\Batch9\Repositories\F43RampedContractsRepository;
use App\Production\Batch9\Services\F43RampedContractsService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F43RampedContractsTest extends TestCase
{
    private Capsule $capsule;
    private F43RampedContractsController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f43_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f43_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f43_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch9-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('i', 32)));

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
            'id' => 'key_f43_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f43_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f43_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F43RampedContractsService(new F43RampedContractsRepository(), $this->resilience);
        $this->controller = new F43RampedContractsController(new InvoiseAuthGuard(), $service);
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
            'contract_id' => 'ctr_b2b_2027_001',
            'customer_id' => 'cust_acme_corp',
            'currency' => 'USD',
            'ramps' => [
                [
                    'phase' => 1,
                    'start_date' => '2027-01-01',
                    'end_date' => '2027-12-31',
                    'seats' => 50,
                    'unit_price_cents' => 4500,
                    'months' => 12,
                ],
                [
                    'phase' => 2,
                    'start_date' => '2028-01-01',
                    'end_date' => '2028-12-31',
                    'seats' => 100,
                    'unit_price_cents' => 4000,
                    'months' => 12,
                ],
            ],
            'co_term_addon' => [
                'additional_seats' => 25,
                'unit_price_cents' => 4000,
                'remaining_months' => 6,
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

    public function test_execute_calculates_multi_year_ramp_tcv_acv_co_term_and_signed_hash(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-001',
        ];
        $res = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), $headers),
        );
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('contract_active', $body['data']['status']);
        $this->assertFalse($body['data']['degraded_fallback_used']);

        // Phase 1: 50 * 4500 * 12 = 2,700,000; Phase 2: 100 * 4000 * 12 = 4,800,000; TCV = 7,500,000
        // ACV (24 months): 7,500,000 * 12 / 24 = 3,750,000
        // Co-term addon: 25 * 4000 * 6 = 600,000; Grand Total = 8,100,000
        $result = $body['data']['result'];
        $this->assertSame(2700000, $result['phases'][0]['phase_total_cents']);
        $this->assertSame(4800000, $result['phases'][1]['phase_total_cents']);
        $this->assertSame(7500000, $result['total_contract_value_cents']);
        $this->assertSame(3750000, $result['acv_cents']);
        $this->assertSame(600000, $result['co_term_addon_cents']);
        $this->assertSame(8100000, $result['grand_total_tcv_cents']);
        $this->assertTrue($result['invoices_issued']);
        $this->assertTrue($result['co_term_addon']['invoice_issued']);
        $this->assertSame(64, strlen((string) $result['contract_sha256']));
        $this->assertSame(F43RampedContractsService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_idempotent_replay_returns_200_with_same_record_and_hash(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-replay',
        ];
        $res1 = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), $headers),
        );
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), $headers),
        );
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);

        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
        $this->assertSame($body1['data']['result']['contract_sha256'], $body2['data']['result']['contract_sha256']);
    }

    public function test_rejects_overlapping_inverted_and_out_of_order_ramp_windows(): void
    {
        $invertedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload([
            'ramps' => [
                [
                    'phase' => 1,
                    'start_date' => '2027-12-31',
                    'end_date' => '2027-01-01',
                    'seats' => 10,
                    'unit_price_cents' => 1000,
                    'months' => 12,
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-inverted',
        ]));
        $this->assertSame(400, $invertedRes->getStatusCode());
        /** @var array<string, mixed> $invBody */
        $invBody = json_decode((string) $invertedRes->getContent(), true);
        $this->assertSame('INVALID_RAMP_WINDOW', $invBody['error']['code']);

        $overlapRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload([
            'ramps' => [
                [
                    'phase' => 1,
                    'start_date' => '2027-01-01',
                    'end_date' => '2027-12-31',
                    'seats' => 10,
                    'unit_price_cents' => 1000,
                    'months' => 12,
                ],
                [
                    'phase' => 2,
                    'start_date' => '2027-12-15',
                    'end_date' => '2028-12-31',
                    'seats' => 20,
                    'unit_price_cents' => 900,
                    'months' => 12,
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-overlap',
        ]));
        $this->assertSame(400, $overlapRes->getStatusCode());
        /** @var array<string, mixed> $ovBody */
        $ovBody = json_decode((string) $overlapRes->getContent(), true);
        $this->assertSame('INVALID_RAMP_WINDOW', $ovBody['error']['code']);

        $outOfOrderRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload([
            'ramps' => [
                [
                    'phase' => 1,
                    'start_date' => '2028-01-01',
                    'end_date' => '2028-12-31',
                    'seats' => 20,
                    'unit_price_cents' => 900,
                    'months' => 12,
                ],
                [
                    'phase' => 2,
                    'start_date' => '2027-01-01',
                    'end_date' => '2027-12-31',
                    'seats' => 10,
                    'unit_price_cents' => 1000,
                    'months' => 12,
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-order',
        ]));
        $this->assertSame(400, $outOfOrderRes->getStatusCode());
    }

    public function test_rejects_invalid_currency_and_co_term_addon(): void
    {
        $badCurrency = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload([
            'currency' => 'US',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-curr',
        ]));
        $this->assertSame(400, $badCurrency->getStatusCode());

        $badAddon = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload([
            'co_term_addon' => [
                'additional_seats' => 0,
                'unit_price_cents' => 4000,
                'remaining_months' => 3,
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-addon',
        ]));
        $this->assertSame(400, $badAddon->getStatusCode());
    }

    public function test_optimistic_locking_conflict_and_successful_update(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-lock',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/ramped-contracts/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/ramped-contracts/' . $id, $this->validPayload([
            'expected_version' => 1,
            'co_term_addon' => null,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(0, $updated['data']['result']['co_term_addon_cents']);
        $this->assertSame(7500000, $updated['data']['result']['grand_total_tcv_cents']);
    }

    public function test_cross_tenant_idor_and_delete_preserves_quota_ledger_without_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/ramped-contracts/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/ramped-contracts?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/ramped-contracts/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/ramped-contracts/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/ramped-contracts', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f43-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_draft_schedule', $body['data']['status']);
        $this->assertFalse($body['data']['result']['invoices_issued']);
        $this->assertFalse($body['data']['result']['co_term_addon']['invoice_issued']);
        $this->assertSame('draft_schedule_only', $body['data']['result']['schedule_state']);
    }
}
