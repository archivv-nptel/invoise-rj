<?php

declare(strict_types=1);

namespace Tests\Production\Batch16;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Controllers\F78MarginLeakageAuditorController;
use App\Production\Batch16\Repositories\F78MarginLeakageAuditorRepository;
use App\Production\Batch16\Services\F78MarginLeakageAuditorService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F78MarginLeakageAuditorTest extends TestCase
{
    private Capsule $capsule;
    private F78MarginLeakageAuditorController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f78_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f78_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f78_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch16-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('t', 32)));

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
        $batch16Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001601_create_prod_batch16_tables.php';
        $batch16Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f78_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f78_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f78_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F78MarginLeakageAuditorService(new F78MarginLeakageAuditorRepository(), $this->resilience);
        $this->controller = new F78MarginLeakageAuditorController(new InvoiseAuthGuard(), $service);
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
            'audit_run_id' => 'audit_20261219_001',
            'currency' => 'USD',
            'entries' => [
                [
                    'account_id' => 'acct_101',
                    'metric_key' => 'api_calls',
                    'metered_units' => 1500,
                    'invoiced_units' => 1000,
                    'unit_price_cents' => 2,
                    'free_tier_units' => 200,
                    'is_benign_free_tier' => false,
                ],
                [
                    'account_id' => 'acct_102',
                    'metric_key' => 'sandbox_calls',
                    'metered_units' => 900,
                    'invoiced_units' => 0,
                    'unit_price_cents' => 5,
                    'free_tier_units' => 100,
                    'is_benign_free_tier' => true,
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

    public function test_execute_detects_margin_leakage_and_filters_benign_free_tier(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/margin-leakage-auditor',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f78-leakage',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('margin_leakage_detected', $body['data']['status']);
        // acct_101: billable = 1500 - 200 = 1300; unbilled = 1300 - 1000 = 300; leakage = 300 * 2 = 600
        // acct_102: benign free tier -> filtered, unbilled = 0, leakage = 0
        $this->assertSame(600, $body['data']['result']['total_leakage_cents']);
        $this->assertSame(1, $body['data']['result']['flagged_accounts_count']);
        $this->assertSame(1, $body['data']['result']['filtered_free_tier_count']);
        $this->assertTrue($body['data']['result']['finance_only']);
        $this->assertSame(64, strlen((string) $body['data']['result']['leakage_report_sha256']));
        $this->assertCount(2, $body['data']['result']['line_breakdown']);
        $this->assertSame(300, $body['data']['result']['line_breakdown'][0]['unbilled_units']);
        $this->assertSame(0, $body['data']['result']['line_breakdown'][1]['leakage_cents']);
    }

    public function test_execute_returns_clean_no_leakage_when_fully_invoiced_or_benign(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/margin-leakage-auditor',
            $this->validPayload([
                'audit_run_id' => 'audit_clean_001',
                'entries' => [
                    [
                        'account_id' => 'acct_201',
                        'metric_key' => 'api_calls',
                        'metered_units' => 1200,
                        'invoiced_units' => 1000,
                        'unit_price_cents' => 3,
                        'free_tier_units' => 200,
                        'is_benign_free_tier' => false,
                    ],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f78-clean',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('clean_no_leakage', $body['data']['status']);
        $this->assertSame(0, $body['data']['result']['total_leakage_cents']);
        $this->assertSame(0, $body['data']['result']['flagged_accounts_count']);
        $this->assertSame(0, $body['data']['result']['filtered_free_tier_count']);
    }

    public function test_rejects_invalid_entries_and_currency_with_400(): void
    {
        $badCurrency = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/margin-leakage-auditor',
            $this->validPayload(['currency' => 'US']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f78-bad-curr',
            ],
        ));
        $this->assertSame(400, $badCurrency->getStatusCode());
        $this->assertStringContainsString('INVALID_AUDIT_INPUT', (string) $badCurrency->getContent());

        $emptyEntries = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/margin-leakage-auditor',
            $this->validPayload(['entries' => []]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f78-empty-entries',
            ],
        ));
        $this->assertSame(400, $emptyEntries->getStatusCode());

        $negativeUnits = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/margin-leakage-auditor',
            $this->validPayload([
                'entries' => [
                    [
                        'account_id' => 'acct_neg',
                        'metric_key' => 'storage_gb',
                        'metered_units' => -1,
                        'invoiced_units' => 0,
                        'unit_price_cents' => 10,
                        'free_tier_units' => 0,
                        'is_benign_free_tier' => false,
                    ],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f78-neg-units',
            ],
        ));
        $this->assertSame(400, $negativeUnits->getStatusCode());
        $this->assertStringContainsString('INVALID_AUDIT_ENTRY', (string) $negativeUnits->getContent());
    }

    public function test_idempotent_replay_returns_200_without_duplicating_record(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f78-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/margin-leakage-auditor', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);
    }

    public function test_optimistic_locking_returns_409_on_stale_version_and_updates_on_match(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f78-lock',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/margin-leakage-auditor/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/margin-leakage-auditor/' . $id, $this->validPayload([
            'expected_version' => 1,
            'entries' => [
                [
                    'account_id' => 'acct_101',
                    'metric_key' => 'api_calls',
                    'metered_units' => 2000,
                    'invoiced_units' => 1000,
                    'unit_price_cents' => 2,
                    'free_tier_units' => 200,
                    'is_benign_free_tier' => false,
                ],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $updRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        // billable = 2000 - 200 = 1800; unbilled = 1800 - 1000 = 800; leakage = 800 * 2 = 1600
        $this->assertSame(1600, $updBody['data']['result']['total_leakage_cents']);
        $this->assertSame(2, $updBody['data']['version']);
    }

    public function test_cross_tenant_idor_404_and_delete_preserves_quota_ledger_without_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f78-idor',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/margin-leakage-auditor/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/margin-leakage-auditor/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $delRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/margin-leakage-auditor/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_omits_line_breakdown_and_auth_guard_fails_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/margin-leakage-auditor', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f78-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_summary_leakage_audit', $body['data']['status']);
        $this->assertSame(600, $body['data']['result']['total_leakage_cents']);
        $this->assertSame(1, $body['data']['result']['flagged_accounts_count']);
        $this->assertSame(1, $body['data']['result']['filtered_free_tier_count']);
        $this->assertArrayNotHasKey('line_breakdown', $body['data']['result']);
    }
}
