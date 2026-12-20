<?php

declare(strict_types=1);

namespace Tests\Production\Batch13;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Controllers\F62MarketplaceSplitsController;
use App\Production\Batch13\Repositories\F62MarketplaceSplitsRepository;
use App\Production\Batch13\Services\F62MarketplaceSplitsService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F62MarketplaceSplitsTest extends TestCase
{
    private Capsule $capsule;
    private F62MarketplaceSplitsController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f62_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f62_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f62_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch13-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('m', 32)));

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
        $batch13Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001301_create_prod_batch13_tables.php';
        $batch13Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f62_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f62_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f62_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F62MarketplaceSplitsService(new F62MarketplaceSplitsRepository(), $this->resilience);
        $this->controller = new F62MarketplaceSplitsController(new InvoiseAuthGuard(), $service);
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
            'payment_id' => 'pay_mkt_001',
            'currency' => 'USD',
            'gross_amount_cents' => 100,
            'splits' => [
                [
                    'party_id' => 'seller-1099',
                    'share_bps' => 3333,
                    'tax_regime' => '1099',
                    'withholding_bps' => 2400,
                    'prior_clawback_cents' => 10,
                ],
                [
                    'party_id' => 'seller-tds',
                    'share_bps' => 3333,
                    'tax_regime' => 'TDS',
                    'withholding_bps' => 1000,
                    'prior_clawback_cents' => 50,
                ],
                [
                    'party_id' => 'platform-exempt',
                    'share_bps' => 3334,
                    'tax_regime' => 'EXEMPT',
                    'withholding_bps' => 0,
                    'prior_clawback_cents' => 0,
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

    public function test_execute_allocates_penny_exact_remainder_withholding_and_clawback(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f62-penny-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('payout_ledger_settled', $body['data']['status']);
        $this->assertFalse($body['data']['degraded_fallback_used']);

        /** @var array<string, mixed> $result */
        $result = $body['data']['result'];
        $this->assertTrue($result['penny_exact_verified']);
        $this->assertTrue($result['disbursements_released']);
        $this->assertSame(100, $result['total_allocated_cents']);
        $this->assertSame(1, $result['remainder_cents_distributed']);
        $this->assertSame(11, $result['total_tax_withheld_cents']);
        $this->assertSame(40, $result['total_clawback_applied_cents']);
        $this->assertSame(49, $result['total_net_payout_cents']);
        $this->assertSame(20, $result['total_remaining_clawback_cents']);
        $this->assertSame(64, strlen((string) $result['payout_ledger_sha256']));

        /** @var list<array<string, mixed>> $allocations */
        $allocations = $result['allocations'];
        $this->assertCount(3, $allocations);

        // Party 0 (1099): receives remainder cent (33 + 1 = 34), 24% withheld = 8, clawback = 10, net = 16
        $this->assertSame(34, $allocations[0]['allocated_cents']);
        $this->assertSame(8, $allocations[0]['tax_withheld_cents']);
        $this->assertSame(10, $allocations[0]['clawback_applied_cents']);
        $this->assertSame(16, $allocations[0]['net_payout_cents']);
        $this->assertSame(0, $allocations[0]['remaining_clawback_cents']);

        // Party 1 (TDS): 33 allocated, 10% withheld = 3, after_tax = 30, prior clawback 50 capped at 30, net = 0, remaining = 20
        $this->assertSame(33, $allocations[1]['allocated_cents']);
        $this->assertSame(3, $allocations[1]['tax_withheld_cents']);
        $this->assertSame(30, $allocations[1]['clawback_applied_cents']);
        $this->assertSame(0, $allocations[1]['net_payout_cents']);
        $this->assertSame(20, $allocations[1]['remaining_clawback_cents']);

        // Party 2 (EXEMPT): 33 allocated, 0 withheld, 0 clawback, net = 33
        $this->assertSame(33, $allocations[2]['allocated_cents']);
        $this->assertSame(0, $allocations[2]['tax_withheld_cents']);
        $this->assertSame(0, $allocations[2]['clawback_applied_cents']);
        $this->assertSame(33, $allocations[2]['net_payout_cents']);
        $this->assertSame(0, $allocations[2]['remaining_clawback_cents']);
    }

    public function test_rejects_invalid_split_bps_total_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload([
                'splits' => [
                    [
                        'party_id' => 'seller-a',
                        'share_bps' => 5000,
                        'tax_regime' => '1099',
                        'withholding_bps' => 0,
                        'prior_clawback_cents' => 0,
                    ],
                    [
                        'party_id' => 'seller-b',
                        'share_bps' => 4999,
                        'tax_regime' => 'EXEMPT',
                        'withholding_bps' => 0,
                        'prior_clawback_cents' => 0,
                    ],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f62-bad-bps',
            ],
        ));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('INVALID_SPLIT_BPS_TOTAL', (string) $res->getContent());
    }

    public function test_execute_replays_idempotently_with_200(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f62-replay-001',
        ];

        $res1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            $headers,
        ));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);

        $res2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            $headers,
        ));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_update_enforces_optimistic_locking_with_409(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f62-lock',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/marketplace-splits/' . $id,
            $this->validPayload(['expected_version' => 7]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/marketplace-splits/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'gross_amount_cents' => 200,
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $updRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(200, $updated['data']['result']['total_allocated_cents']);
        $this->assertTrue($updated['data']['result']['penny_exact_verified']);
    }

    public function test_cross_tenant_idor_returns_404_and_list_is_scoped(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f62-idor',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/marketplace-splits/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorShow->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorShow->headers->get('Cache-Control'));

        $listB = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/marketplace-splits',
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ));
        $this->assertSame(200, $listB->getStatusCode());
        /** @var array<string, mixed> $listBodyB */
        $listBodyB = json_decode((string) $listB->getContent(), true);
        $this->assertSame(0, $listBodyB['count']);
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f62-delete',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();

        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/marketplace-splits/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $delRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $ledgerAfter = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();
        $this->assertSame($ledgerBefore, $ledgerAfter);

        $afterDel = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/marketplace-splits/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_holds_payouts_without_releasing_disbursements(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);

        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f62-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_payout_hold', $body['data']['status']);
        $this->assertFalse($body['data']['result']['disbursements_released']);
        $this->assertTrue($body['data']['result']['penny_exact_verified']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Roles' => 'admin',
            ],
        ));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/marketplace-splits',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
