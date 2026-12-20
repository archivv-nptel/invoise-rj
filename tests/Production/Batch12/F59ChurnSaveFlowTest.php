<?php

declare(strict_types=1);

namespace Tests\Production\Batch12;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Controllers\F59ChurnSaveFlowController;
use App\Production\Batch12\Repositories\F59ChurnSaveFlowRepository;
use App\Production\Batch12\Services\F59ChurnSaveFlowService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F59ChurnSaveFlowTest extends TestCase
{
    private Capsule $capsule;
    private F59ChurnSaveFlowController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f59_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f59_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f59_viewer_key_0003';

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
            'id' => 'key_f59_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f59_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f59_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F59ChurnSaveFlowService(new F59ChurnSaveFlowRepository(), $this->resilience);
        $this->controller = new F59ChurnSaveFlowController(new InvoiseAuthGuard(), $service);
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
            'subscription_id' => 'sub_churn_01',
            'customer_id' => 'cust_churn_01',
            'current_mrr_cents' => 10000,
            'currency' => 'USD',
            'cancel_reason' => 'too_expensive',
            'buyer_action' => 'accept_offer',
            'one_click_exit_available' => true,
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

    public function test_execute_accept_offer_deflects_and_computes_retained_mrr_for_all_reasons(): void
    {
        $cases = [
            ['too_expensive', 'discount_30pct_3m', 3000, 0, 7000],
            ['seasonal_pause', 'pause_60_days', 0, 60, 10000],
            ['missing_feature', 'downgrade_starter', 5000, 0, 5000],
            ['switching_competitor', 'discount_25pct_6m', 2500, 0, 7500],
        ];

        foreach ($cases as $idx => [$reason, $expectedOffer, $expectedDiscountBps, $expectedPauseDays, $expectedRetained]) {
            $res = $this->controller->execute($this->makeRequest(
                'POST',
                '/api/v2/invoise_rj/churn-save-flow',
                $this->validPayload([
                    'subscription_id' => 'sub_case_' . $idx,
                    'cancel_reason' => $reason,
                    'buyer_action' => 'accept_offer',
                ]),
                [
                    'Authorization' => 'Bearer ' . $this->tokenA,
                    'Idempotency-Key' => 'idem-f59-reason-' . $idx,
                ],
            ));

            $this->assertSame(201, $res->getStatusCode());
            $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

            /** @var array<string, mixed> $body */
            $body = json_decode((string) $res->getContent(), true);
            $this->assertFalse($body['replayed']);
            $this->assertSame('deflected_saved', $body['data']['status']);
            $this->assertTrue($body['data']['result']['deflected']);
            $this->assertSame($expectedOffer, $body['data']['result']['offer_type']);
            $this->assertSame($expectedDiscountBps, $body['data']['result']['discount_bps']);
            $this->assertSame($expectedPauseDays, $body['data']['result']['pause_days']);
            $this->assertSame($expectedRetained, $body['data']['result']['retained_mrr_cents']);
            $this->assertSame(64, strlen((string) $body['data']['result']['flow_audit_sha256']));
        }
    }

    public function test_execute_present_offer_and_immediate_one_click_cancel_with_idempotent_replay(): void
    {
        $presentRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload([
                'cancel_reason' => 'seasonal_pause',
                'buyer_action' => 'present_offer',
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-present',
            ],
        ));
        $this->assertSame(201, $presentRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $presentRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $presentBody */
        $presentBody = json_decode((string) $presentRes->getContent(), true);
        $this->assertSame('offer_presented', $presentBody['data']['status']);
        $this->assertFalse($presentBody['data']['result']['deflected']);
        $this->assertSame(10000, $presentBody['data']['result']['retained_mrr_cents']);

        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f59-cancel',
        ];
        $cancelRes1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['buyer_action' => 'one_click_cancel']),
            $headers,
        ));
        $this->assertSame(201, $cancelRes1->getStatusCode());

        /** @var array<string, mixed> $cancelBody1 */
        $cancelBody1 = json_decode((string) $cancelRes1->getContent(), true);
        $this->assertSame('cancelled_immediate', $cancelBody1['data']['status']);
        $this->assertFalse($cancelBody1['data']['result']['deflected']);
        $this->assertSame(0, $cancelBody1['data']['result']['retained_mrr_cents']);

        $cancelRes2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['buyer_action' => 'one_click_cancel']),
            $headers,
        ));
        $this->assertSame(200, $cancelRes2->getStatusCode());

        /** @var array<string, mixed> $cancelBody2 */
        $cancelBody2 = json_decode((string) $cancelRes2->getContent(), true);
        $this->assertTrue($cancelBody2['replayed']);
        $this->assertSame($cancelBody1['data']['id'], $cancelBody2['data']['id']);
    }

    public function test_rejects_ftc_click_to_cancel_violation_and_invalid_inputs(): void
    {
        $ftcRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['one_click_exit_available' => false]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-ftc',
            ],
        ));
        $this->assertSame(400, $ftcRes->getStatusCode());
        $this->assertStringContainsString('FTC_CLICK_TO_CANCEL_VIOLATION', (string) $ftcRes->getContent());
        $this->assertStringContainsString('no-store', (string) $ftcRes->headers->get('Cache-Control'));

        $reasonRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['cancel_reason' => 'unknown_reason']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-bad-reason',
            ],
        ));
        $this->assertSame(400, $reasonRes->getStatusCode());
        $this->assertStringContainsString('INVALID_CANCEL_REASON', (string) $reasonRes->getContent());

        $actionRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['buyer_action' => 'force_lock_in']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-bad-action',
            ],
        ));
        $this->assertSame(400, $actionRes->getStatusCode());
        $this->assertStringContainsString('INVALID_BUYER_ACTION', (string) $actionRes->getContent());

        $mrrRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['current_mrr_cents' => 0]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-bad-mrr',
            ],
        ));
        $this->assertSame(400, $mrrRes->getStatusCode());
        $this->assertStringContainsString('INVALID_CHURN_SAVE_PAYLOAD', (string) $mrrRes->getContent());
    }

    public function test_index_lists_only_tenant_records(): void
    {
        $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-list-a',
            ],
        ));
        $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['subscription_id' => 'sub_beta_01']),
            [
                'Authorization' => 'Bearer ' . $this->tokenB,
                'Idempotency-Key' => 'idem-f59-list-b',
            ],
        ));

        $listRes = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/churn-save-flow?limit=10',
            [],
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);
        $this->assertSame('tenant-alpha', $listBody['data'][0]['tenant_id']);
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['buyer_action' => 'present_offer']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-crud',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/churn-save-flow/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/churn-save-flow/' . $id,
            $this->validPayload([
                'expected_version' => 7,
                'buyer_action' => 'accept_offer',
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/churn-save-flow/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'buyer_action' => 'accept_offer',
                'cancel_reason' => 'missing_feature',
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updBody['data']['version']);
        $this->assertSame('deflected_saved', $updBody['data']['status']);
        $this->assertSame(5000, $updBody['data']['result']['retained_mrr_cents']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();

        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/churn-save-flow/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame(
            $ledgerBefore,
            $this->capsule->table('invoise_rj_usage_quota_ledger')
                ->where('tenant_id', 'tenant-alpha')
                ->count(),
        );

        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $afterDel = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/churn-save-flow/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_permits_immediate_safe_cancel(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(['buyer_action' => 'accept_offer']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f59-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_direct_cancel_safe', $body['data']['status']);
        $this->assertFalse($body['data']['result']['deflected']);
        $this->assertSame(0, $body['data']['result']['retained_mrr_cents']);
        $this->assertSame('none', $body['data']['result']['offer_type']);
    }

    public function test_auth_guard_fail_closed_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/churn-save-flow',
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
            '/api/v2/invoise_rj/churn-save-flow',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
