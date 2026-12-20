<?php

declare(strict_types=1);

namespace Tests\Production\Batch10;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Controllers\F48SpendCapWebhooksController;
use App\Production\Batch10\Repositories\F48SpendCapWebhooksRepository;
use App\Production\Batch10\Services\F48SpendCapWebhooksService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F48SpendCapWebhooksTest extends TestCase
{
    private Capsule $capsule;
    private F48SpendCapWebhooksController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f48_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f48_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f48_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch10-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('n', 32)));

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
        $batch10Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001001_create_prod_batch10_tables.php';
        $batch10Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f48_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f48_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f48_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F48SpendCapWebhooksService(new F48SpendCapWebhooksRepository(), $this->resilience);
        $this->controller = new F48SpendCapWebhooksController(new InvoiseAuthGuard(), $service);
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
            'customer_id' => 'cust_acme_01',
            'currency' => 'USD',
            'spend_cents' => 85000,
            'hard_cap_cents' => 100000,
            'baseline_daily_cents' => 30000,
            'soft_thresholds_pct' => [50, 80, 95],
            'hysteresis_window_seconds' => 300,
            'seconds_since_last_alert' => 600,
            'webhook_url' => 'https://hooks.example.com/invoise/spend-cap',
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

    public function test_execute_detects_threshold_breach_anomaly_spike_signs_hmac_and_meets_sla(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/spend-cap-webhooks',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f48-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('dispatched', $body['data']['status']);
        $this->assertEquals(85.0, $body['data']['result']['utilization_pct']);
        $this->assertSame([50, 80], $body['data']['result']['breached_thresholds_pct']);
        $this->assertTrue($body['data']['result']['anomaly_spike_detected']);
        $this->assertFalse($body['data']['result']['suppressed_by_hysteresis']);
        $this->assertTrue($body['data']['result']['dispatched']);
        $this->assertSame(64, strlen((string) $body['data']['result']['webhook_signature_hmac']));
        $this->assertTrue($body['data']['result']['sla']['sla_met']);
        $this->assertSame(F48SpendCapWebhooksService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_hysteresis_window_suppresses_alert_storm(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/spend-cap-webhooks',
            $this->validPayload([
                'hysteresis_window_seconds' => 600,
                'seconds_since_last_alert' => 45,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f48-hysteresis',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('suppressed', $body['data']['status']);
        $this->assertTrue($body['data']['result']['alert_triggered']);
        $this->assertTrue($body['data']['result']['suppressed_by_hysteresis']);
        $this->assertFalse($body['data']['result']['dispatched']);
    }

    public function test_rejects_unsafe_ssrf_webhook_urls(): void
    {
        $unsafeUrls = [
            'http://hooks.example.com/spend-cap',
            'https://localhost/webhook',
            'https://127.0.0.1/webhook',
            'https://169.254.169.254/latest/meta-data',
            'https://10.0.0.1/internal',
            'https://192.168.1.50/hook',
            'https://[::1]/webhook',
        ];

        foreach ($unsafeUrls as $index => $url) {
            $res = $this->controller->execute($this->makeRequest(
                'POST',
                '/api/v2/invoise_rj/spend-cap-webhooks',
                $this->validPayload(['webhook_url' => $url]),
                [
                    'Authorization' => 'Bearer ' . $this->tokenA,
                    'Idempotency-Key' => 'idem-f48-ssrf-' . $index,
                ],
            ));

            $this->assertSame(400, $res->getStatusCode(), 'Expected 400 for unsafe URL: ' . $url);
            $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

            /** @var array<string, mixed> $body */
            $body = json_decode((string) $res->getContent(), true);
            $this->assertSame('UNSAFE_WEBHOOK_URL', $body['error']['code']);
        }
    }

    public function test_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f48-replay',
        ];

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);

        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_optimistic_locking_409_and_cross_tenant_idor_404(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f48-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/spend-cap-webhooks/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorRes->headers->get('Cache-Control'));

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/spend-cap-webhooks?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/spend-cap-webhooks/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/spend-cap-webhooks/' . $id, $this->validPayload([
            'expected_version' => 1,
            'spend_cents' => 105000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertTrue($updated['data']['result']['hard_cap_breached']);
    }

    public function test_delete_soft_deletes_without_ledger_refund_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f48-delete',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/spend-cap-webhooks/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $delRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/spend-cap-webhooks/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_queues_locally_and_auth_guard_fails_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/spend-cap-webhooks', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f48-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertFalse($body['data']['result']['dispatched']);
        $this->assertSame('degraded_local_queue', $body['data']['status']);
        $this->assertSame(64, strlen((string) $body['data']['result']['webhook_signature_hmac']));
    }
}
