<?php

declare(strict_types=1);

namespace Tests\Production\Batch12;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Controllers\F57DoubleEntrySubledgerController;
use App\Production\Batch12\Repositories\F57DoubleEntrySubledgerRepository;
use App\Production\Batch12\Services\F57DoubleEntrySubledgerService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F57DoubleEntrySubledgerTest extends TestCase
{
    private Capsule $capsule;
    private F57DoubleEntrySubledgerController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f57_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f57_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f57_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch12-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('q', 32)));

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
        $batch12Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001201_create_prod_batch12_tables.php';
        $batch12Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f57_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f57_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f57_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F57DoubleEntrySubledgerService(new F57DoubleEntrySubledgerRepository(), $this->resilience);
        $this->controller = new F57DoubleEntrySubledgerController(new InvoiseAuthGuard(), $service);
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
            'journal_ref' => 'JE-2026-12-001',
            'accounting_period' => '2026-12',
            'period_locked' => false,
            'erp_target' => 'netsuite',
            'currency' => 'USD',
            'allowed_coa_codes' => ['1200-AR', '4000-REV', '2100-TAX'],
            'lines' => [
                [
                    'account_code' => '1200-AR',
                    'debit_cents' => 110000,
                    'credit_cents' => 0,
                    'memo' => 'Invoice INV-1001 receivable',
                ],
                [
                    'account_code' => '4000-REV',
                    'debit_cents' => 0,
                    'credit_cents' => 100000,
                    'memo' => 'Subscription revenue',
                ],
                [
                    'account_code' => '2100-TAX',
                    'debit_cents' => 0,
                    'credit_cents' => 10000,
                    'memo' => 'Sales tax payable',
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

    public function test_execute_posts_balanced_netsuite_and_xero_journals_with_trial_balance_verified(): void
    {
        $nsRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(['erp_target' => 'netsuite']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-ns',
            ],
        ));
        $this->assertSame(201, $nsRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $nsRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $nsBody */
        $nsBody = json_decode((string) $nsRes->getContent(), true);
        $this->assertFalse($nsBody['replayed']);
        $this->assertSame('synced', $nsBody['data']['status']);
        $this->assertTrue($nsBody['data']['result']['trial_balance_verified']);
        $this->assertTrue($nsBody['data']['result']['live_erp_push']);
        $this->assertSame(110000, $nsBody['data']['result']['total_debit_cents']);
        $this->assertSame(110000, $nsBody['data']['result']['total_credit_cents']);
        $this->assertSame('netsuite', $nsBody['data']['result']['erp_journal_payload']['target']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $nsBody['data']['result']['journal_sha256']);

        $xeroRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload([
                'journal_ref' => 'JE-2026-12-002',
                'erp_target' => 'xero',
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-xero',
            ],
        ));
        $this->assertSame(201, $xeroRes->getStatusCode());
        /** @var array<string, mixed> $xeroBody */
        $xeroBody = json_decode((string) $xeroRes->getContent(), true);
        $this->assertSame('xero', $xeroBody['data']['result']['erp_journal_payload']['target']);
        $this->assertTrue($xeroBody['data']['result']['trial_balance_verified']);
        $this->assertNotSame(
            $nsBody['data']['result']['journal_sha256'],
            $xeroBody['data']['result']['journal_sha256'],
        );
    }

    public function test_execute_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f57-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(),
            $headers,
        ));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);

        $res2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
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

    public function test_rejects_locked_accounting_period(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(['period_locked' => true]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-locked',
            ],
        ));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('ACCOUNTING_PERIOD_LOCKED', (string) $res->getContent());
    }

    public function test_rejects_invalid_coa_account_mapping_and_invalid_journal_line(): void
    {
        $coaRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload([
                'lines' => [
                    ['account_code' => '9999-UNKNOWN', 'debit_cents' => 5000, 'credit_cents' => 0, 'memo' => 'Bad account'],
                    ['account_code' => '4000-REV', 'debit_cents' => 0, 'credit_cents' => 5000, 'memo' => 'Rev'],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-coa',
            ],
        ));
        $this->assertSame(400, $coaRes->getStatusCode());
        $this->assertStringContainsString('INVALID_COA_ACCOUNT_MAPPING', (string) $coaRes->getContent());

        $bothZeroRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload([
                'lines' => [
                    ['account_code' => '1200-AR', 'debit_cents' => 0, 'credit_cents' => 0, 'memo' => 'Empty line'],
                    ['account_code' => '4000-REV', 'debit_cents' => 0, 'credit_cents' => 5000, 'memo' => 'Rev'],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-zero-line',
            ],
        ));
        $this->assertSame(400, $bothZeroRes->getStatusCode());
        $this->assertStringContainsString('INVALID_JOURNAL_LINE', (string) $bothZeroRes->getContent());

        $bothPosRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload([
                'lines' => [
                    ['account_code' => '1200-AR', 'debit_cents' => 5000, 'credit_cents' => 5000, 'memo' => 'Two-sided line'],
                    ['account_code' => '4000-REV', 'debit_cents' => 0, 'credit_cents' => 5000, 'memo' => 'Rev'],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-both-pos',
            ],
        ));
        $this->assertSame(400, $bothPosRes->getStatusCode());
        $this->assertStringContainsString('INVALID_JOURNAL_LINE', (string) $bothPosRes->getContent());
    }

    public function test_rejects_unbalanced_journal_entry(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload([
                'lines' => [
                    ['account_code' => '1200-AR', 'debit_cents' => 110000, 'credit_cents' => 0, 'memo' => 'AR'],
                    ['account_code' => '4000-REV', 'debit_cents' => 0, 'credit_cents' => 100000, 'memo' => 'Rev short'],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-unbal',
            ],
        ));
        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('UNBALANCED_JOURNAL_ENTRY', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_tenant_scoped_list(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-crud',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/double-entry-subledger/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $listB = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/double-entry-subledger',
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ));
        $this->assertSame(200, $listB->getStatusCode());
        /** @var array<string, mixed> $listBBody */
        $listBBody = json_decode((string) $listB->getContent(), true);
        $this->assertSame(0, $listBBody['count']);

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/double-entry-subledger/' . $id,
            $this->validPayload(['expected_version' => 7]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/double-entry-subledger/' . $id,
            $this->validPayload(['expected_version' => 1, 'erp_target' => 'quickbooks']),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updBody['data']['version']);
        $this->assertSame('quickbooks', $updBody['data']['result']['erp_target']);
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-del',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();
        $this->assertGreaterThan(0, $ledgerBefore);

        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/double-entry-subledger/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $this->assertSame(
            $ledgerBefore,
            $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count(),
        );

        $afterDelGet = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/double-entry-subledger/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelGet->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/double-entry-subledger/' . $id,
            $this->validPayload(['expected_version' => 1]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_stages_export_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Roles' => 'admin',
            ],
        ));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/double-entry-subledger',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f57-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_staged_export', $body['data']['status']);
        $this->assertFalse($body['data']['result']['live_erp_push']);
        $this->assertTrue($body['data']['result']['trial_balance_verified']);
    }
}
