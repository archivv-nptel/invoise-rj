<?php

declare(strict_types=1);

namespace Tests\Production\Batch12;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch12\Controllers\F58UsageBackfillDedupController;
use App\Production\Batch12\Repositories\F58UsageBackfillDedupRepository;
use App\Production\Batch12\Services\F58UsageBackfillDedupService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F58UsageBackfillDedupTest extends TestCase
{
    private Capsule $capsule;
    private F58UsageBackfillDedupController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f58_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f58_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f58_viewer_key_0003';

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
            'id' => 'key_f58_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f58_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f58_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F58UsageBackfillDedupService(new F58UsageBackfillDedupRepository(), $this->resilience);
        $this->controller = new F58UsageBackfillDedupController(new InvoiseAuthGuard(), $service);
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
            'subscription_id' => 'sub_usage_01',
            'billing_period_start' => 1764547200,
            'billing_period_end' => 1767225600,
            'period_closed' => false,
            'currency' => 'USD',
            'events' => [
                [
                    'event_idempotency_key' => 'evt_late_02',
                    'occurred_at' => 1765000200,
                    'units' => 10,
                    'unit_price_cents' => 250,
                ],
                [
                    'event_idempotency_key' => 'evt_late_01',
                    'occurred_at' => 1765000100,
                    'units' => 5,
                    'unit_price_cents' => 200,
                ],
                [
                    'event_idempotency_key' => 'evt_late_02',
                    'occurred_at' => 1765000300,
                    'units' => 99,
                    'unit_price_cents' => 999,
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

    public function test_out_of_order_exact_once_dedup_drops_duplicates_and_sorts_chronologically(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('backfilled_exact_once', $body['data']['status']);
        $this->assertSame(2, $body['data']['result']['unique_event_count']);
        $this->assertSame(1, $body['data']['result']['dedup_dropped_count']);
        $this->assertSame(15, $body['data']['result']['total_units']);
        $this->assertSame(3500, $body['data']['result']['billable_cents']);
        $this->assertFalse($body['data']['result']['adjustment_memo_issued']);
        $this->assertNull($body['data']['result']['adjustment_memo_sha256']);
        $this->assertSame(64, strlen((string) $body['data']['result']['replay_audit_sha256']));

        /** @var list<array<string, mixed>> $deduped */
        $deduped = $body['data']['result']['deduped_events'];
        $this->assertSame('evt_late_01', $deduped[0]['event_idempotency_key']);
        $this->assertSame('evt_late_02', $deduped[1]['event_idempotency_key']);
        $this->assertSame(10, $deduped[1]['units']);
    }

    public function test_post_close_period_issues_immutable_adjustment_memo(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/late-arriving-usage-backfill-dedup-engine',
            $this->validPayload(['period_closed' => true]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-closed',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('backfilled_credit_memo', $body['data']['status']);
        $this->assertTrue($body['data']['result']['adjustment_memo_issued']);
        $this->assertSame(64, strlen((string) $body['data']['result']['adjustment_memo_sha256']));
        $this->assertSame(
            hash('sha256', 'adjustment_memo|' . $body['data']['result']['replay_audit_sha256']),
            $body['data']['result']['adjustment_memo_sha256'],
        );
    }

    public function test_rejects_invalid_billing_window_and_invalid_events_with_400(): void
    {
        $badWindow = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload([
                'billing_period_start' => 1767225600,
                'billing_period_end' => 1764547200,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-bad-window',
            ],
        ));
        $this->assertSame(400, $badWindow->getStatusCode());
        $this->assertStringContainsString('INVALID_BILLING_WINDOW', (string) $badWindow->getContent());

        $badEvents = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload([
                'events' => [
                    [
                        'event_idempotency_key' => 'evt_bad',
                        'occurred_at' => 1765000100,
                        'units' => 0,
                        'unit_price_cents' => 100,
                    ],
                ],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-bad-events',
            ],
        ));
        $this->assertSame(400, $badEvents->getStatusCode());
        $this->assertStringContainsString('INVALID_USAGE_EVENTS', (string) $badEvents->getContent());
    }

    public function test_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f58-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(),
            $headers,
        ));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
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

    public function test_optimistic_locking_409_and_update_200_and_cross_tenant_idor_404(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-crud',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/usage-backfill-dedup/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $missingVerRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/usage-backfill-dedup/' . $id,
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(400, $missingVerRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/usage-backfill-dedup/' . $id,
            $this->validPayload(['expected_version' => 7]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/usage-backfill-dedup/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'period_closed' => true,
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $updRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame('backfilled_credit_memo', $updated['data']['status']);
        $this->assertSame(2, $updated['data']['version']);
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-del',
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
            '/api/v2/invoise_rj/usage-backfill-dedup/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $delRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $this->assertSame(
            $ledgerBefore,
            $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count(),
        );

        $afterDel = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/usage-backfill-dedup/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_quarantines_without_billing_mutation(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);

        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(['period_closed' => true]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f58-degraded',
            ],
        ));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_quarantine_queue', $body['data']['status']);
        $this->assertFalse($body['data']['result']['billing_mutated']);
        $this->assertSame(0, $body['data']['result']['billable_cents']);
        $this->assertFalse($body['data']['result']['adjustment_memo_issued']);
        $this->assertNull($body['data']['result']['adjustment_memo_sha256']);
        $this->assertSame(2, $body['data']['result']['unique_event_count']);
        $this->assertSame(1, $body['data']['result']['dedup_dropped_count']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403_and_allows_viewer_index(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Roles' => 'admin',
            ],
        ));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/usage-backfill-dedup',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());

        $listRes = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/usage-backfill-dedup?limit=10',
            [],
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
    }
}
