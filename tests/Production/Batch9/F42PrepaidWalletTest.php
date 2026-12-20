<?php

declare(strict_types=1);

namespace Tests\Production\Batch9;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Controllers\F42PrepaidWalletController;
use App\Production\Batch9\Repositories\F42PrepaidWalletRepository;
use App\Production\Batch9\Services\F42PrepaidWalletService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F42PrepaidWalletTest extends TestCase
{
    private Capsule $capsule;
    private F42PrepaidWalletController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f42_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f42_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f42_viewer_key_0003';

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
            'id' => 'key_f42_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f42_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f42_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F42PrepaidWalletService(new F42PrepaidWalletRepository(), $this->resilience);
        $this->controller = new F42PrepaidWalletController(new InvoiseAuthGuard(), $service);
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
            'wallet_id' => 'wlt_enterprise_001',
            'currency' => 'USD',
            'burn_amount_cents' => 3500,
            'allow_overdraft' => false,
            'auto_top_up_threshold_cents' => 2000,
            'auto_top_up_amount_cents' => 5000,
            'as_of_date' => '2026-12-19',
            'grants' => [
                [
                    'grant_id' => 'gr_promo_later',
                    'priority' => 1,
                    'expires_at' => '2027-01-31',
                    'balance_cents' => 1500,
                ],
                [
                    'grant_id' => 'gr_expired',
                    'priority' => 1,
                    'expires_at' => '2026-12-01',
                    'balance_cents' => 9000,
                ],
                [
                    'grant_id' => 'gr_promo_sooner',
                    'priority' => 1,
                    'expires_at' => '2026-12-31',
                    'balance_cents' => 2000,
                ],
                [
                    'grant_id' => 'gr_paid_base',
                    'priority' => 2,
                    'expires_at' => '2027-12-31',
                    'balance_cents' => 1000,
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

    public function test_execute_draws_by_priority_then_earliest_expiry_and_triggers_auto_top_up(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-happy',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('settled_with_auto_top_up', $body['data']['status']);
        $this->assertSame(F42PrepaidWalletService::EVENT_TYPE, $body['event']['type']);

        /** @var array<string, mixed> $result */
        $result = $body['data']['result'];
        $this->assertSame(4500, $result['available_balance_cents']);
        $this->assertSame(1, $result['expired_grant_count']);
        $this->assertSame(9000, $result['expired_balance_cents']);
        $this->assertSame(1000, $result['remaining_balance_cents']);
        $this->assertSame(0, $result['overdraft_cents']);
        $this->assertTrue($result['auto_top_up_triggered']);
        $this->assertSame(6000, $result['post_top_up_balance_cents']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $result['ledger_entry_sha256']);
        $this->assertTrue($result['sla']['sla_met']);
        $this->assertSame(15, $result['sla']['target_draw_ms']);

        /** @var list<array<string, mixed>> $allocations */
        $allocations = $result['draw_allocations'];
        $this->assertCount(2, $allocations);
        $this->assertSame('gr_promo_sooner', $allocations[0]['grant_id']);
        $this->assertSame(2000, $allocations[0]['drawn_cents']);
        $this->assertSame(0, $allocations[0]['remaining_cents']);
        $this->assertSame('gr_promo_later', $allocations[1]['grant_id']);
        $this->assertSame(1500, $allocations[1]['drawn_cents']);
        $this->assertSame(0, $allocations[1]['remaining_cents']);
    }

    public function test_execute_replays_idempotently_with_200(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_insufficient_balance_and_invalid_inputs(): void
    {
        $insufficientRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload([
            'burn_amount_cents' => 4501,
            'allow_overdraft' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-insufficient',
        ]));
        $this->assertSame(400, $insufficientRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $insufficientRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $insufficientBody */
        $insufficientBody = json_decode((string) $insufficientRes->getContent(), true);
        $this->assertSame('INSUFFICIENT_WALLET_BALANCE', $insufficientBody['error']['code']);

        $badCurrencyRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload([
            'currency' => 'US',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-bad-currency',
        ]));
        $this->assertSame(400, $badCurrencyRes->getStatusCode());

        $zeroBurnRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload([
            'burn_amount_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-zero-burn',
        ]));
        $this->assertSame(400, $zeroBurnRes->getStatusCode());
    }

    public function test_allows_overdraft_when_explicitly_enabled(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload([
            'burn_amount_cents' => 5000,
            'allow_overdraft' => true,
            'auto_top_up_threshold_cents' => 0,
            'auto_top_up_amount_cents' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-overdraft',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('settled', $body['data']['status']);
        $this->assertSame(-500, $body['data']['result']['remaining_balance_cents']);
        $this->assertSame(500, $body['data']['result']['overdraft_cents']);
        $this->assertFalse($body['data']['result']['auto_top_up_triggered']);
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/prepaid-wallet/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/prepaid-wallet/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/prepaid-wallet/' . $id, $this->validPayload([
            'expected_version' => 1,
            'burn_amount_cents' => 1000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(3500, $updated['data']['result']['remaining_balance_cents']);
        $this->assertFalse($updated['data']['result']['auto_top_up_triggered']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/prepaid-wallet/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/prepaid-wallet/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_holds_draw_without_auto_top_up_charge(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f42-degraded',
        ]));

        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_hold_only', $body['data']['status']);
        $this->assertFalse($body['data']['result']['auto_top_up_triggered']);
        $this->assertSame(1000, $body['data']['result']['remaining_balance_cents']);
        $this->assertSame(1000, $body['data']['result']['post_top_up_balance_cents']);
    }

    public function test_auth_guard_fails_closed_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/prepaid-wallet', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
