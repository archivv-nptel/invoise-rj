<?php

declare(strict_types=1);

namespace Tests\Production\Batch15;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Controllers\F73UsageGaugeWidgetsController;
use App\Production\Batch15\Repositories\F73UsageGaugeWidgetsRepository;
use App\Production\Batch15\Services\F73UsageGaugeWidgetsService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F73UsageGaugeWidgetsTest extends TestCase
{
    private const TEST_SECRET = 'batch15-test-signing-secret-0123456789abcdef';

    private Capsule $capsule;
    private F73UsageGaugeWidgetsController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f73_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f73_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f73_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . self::TEST_SECRET);
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('s', 32)));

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
        $batch15Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001501_create_prod_batch15_tables.php';
        $batch15Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f73_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f73_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f73_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F73UsageGaugeWidgetsService(new F73UsageGaugeWidgetsRepository(), $this->resilience);
        $this->controller = new F73UsageGaugeWidgetsController(new InvoiseAuthGuard(), $service);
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
            'widget_id' => 'wdg_usage_01',
            'customer_id' => 'cust_acme_99',
            'metric_key' => 'api_requests_monthly',
            'used_units' => 7500,
            'quota_units' => 10000,
            'ttl_seconds' => 600,
            'bundle_size_kb' => 38,
            'theme_accent_hex' => '#10B981',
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

    private function base64UrlDecode(string $encoded): string
    {
        $remainder = strlen($encoded) % 4;
        if ($remainder > 0) {
            $encoded .= str_repeat('=', 4 - $remainder);
        }

        return (string) base64_decode(strtr($encoded, '-_', '+/'), true);
    }

    public function test_execute_issues_signed_hs256_jwt_shadow_dom_config_and_replays(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-001',
        ];
        $before = time();
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload(), $headers));
        $after = time();

        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('widget_token_issued', $body1['data']['status']);
        $this->assertSame(7500, $body1['data']['result']['usage_pct_bps']);
        $this->assertTrue($body1['data']['result']['shadow_dom_isolation']);
        $this->assertTrue($body1['data']['result']['bundle_within_45kb_budget']);
        $this->assertSame('#10B981', $body1['data']['result']['theme_accent_hex']);

        $jwt = (string) $body1['data']['result']['scoped_jwt'];
        $parts = explode('.', $jwt);
        $this->assertCount(3, $parts);

        $expectedSig = rtrim(strtr(base64_encode(hash_hmac('sha256', $parts[0] . '.' . $parts[1], self::TEST_SECRET, true)), '+/', '-_'), '=');
        $this->assertTrue(hash_equals($expectedSig, $parts[2]));

        /** @var array<string, mixed> $jwtHeader */
        $jwtHeader = json_decode($this->base64UrlDecode($parts[0]), true);
        $this->assertSame('HS256', $jwtHeader['alg']);
        $this->assertSame('JWT', $jwtHeader['typ']);

        /** @var array<string, mixed> $jwtClaims */
        $jwtClaims = json_decode($this->base64UrlDecode($parts[1]), true);
        $this->assertSame('invoise-rj', $jwtClaims['iss']);
        $this->assertSame('tenant-alpha', $jwtClaims['tid']);
        $this->assertSame('cust_acme_99', $jwtClaims['sub']);
        $this->assertSame('api_requests_monthly', $jwtClaims['metric']);
        $this->assertGreaterThanOrEqual($before + 600, $jwtClaims['exp']);
        $this->assertLessThanOrEqual($after + 600, $jwtClaims['exp']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_bundle_size_exceeding_45kb_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload([
            'bundle_size_kb' => 46,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-bundle-over',
        ]));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('WIDGET_BUNDLE_SIZE_EXCEEDED', (string) $res->getContent());
    }

    public function test_rejects_invalid_ttl_below_60_and_above_3600_with_400(): void
    {
        $tooShort = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload([
            'ttl_seconds' => 30,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-ttl-low',
        ]));
        $this->assertSame(400, $tooShort->getStatusCode());
        $this->assertStringContainsString('INVALID_WIDGET_TTL', (string) $tooShort->getContent());

        $tooLong = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload([
            'ttl_seconds' => 3601,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-ttl-high',
        ]));
        $this->assertSame(400, $tooLong->getStatusCode());
        $this->assertStringContainsString('INVALID_WIDGET_TTL', (string) $tooLong->getContent());
    }

    public function test_rejects_invalid_theme_hex_and_zero_quota_and_defaults_accent(): void
    {
        $badHex = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload([
            'theme_accent_hex' => 'blue',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-bad-hex',
        ]));
        $this->assertSame(400, $badHex->getStatusCode());
        $this->assertStringContainsString('INVALID_WIDGET_INPUT', (string) $badHex->getContent());

        $zeroQuota = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload([
            'quota_units' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-zero-quota',
        ]));
        $this->assertSame(400, $zeroQuota->getStatusCode());
        $this->assertStringContainsString('INVALID_WIDGET_INPUT', (string) $zeroQuota->getContent());

        $payloadWithoutTheme = $this->validPayload();
        unset($payloadWithoutTheme['theme_accent_hex']);
        $defaultThemeRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $payloadWithoutTheme, [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-default-hex',
        ]));
        $this->assertSame(201, $defaultThemeRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $defaultThemeRes->getContent(), true);
        $this->assertSame('#2563EB', $body['data']['result']['theme_accent_hex']);
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/usage-gauge-widgets', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listed */
        $listed = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listed['count']);

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/usage-gauge-widgets/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/usage-gauge-widgets/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/usage-gauge-widgets/' . $id, $this->validPayload([
            'expected_version' => 1,
            'used_units' => 9000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(9000, $updated['data']['result']['usage_pct_bps']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/usage-gauge-widgets/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/usage-gauge-widgets/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());

        $deleteAgain = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/usage-gauge-widgets/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $deleteAgain->getStatusCode());
    }

    public function test_degraded_fallback_returns_static_gauge_without_jwt(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f73-degraded',
        ]));

        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_static_gauge_only', $body['data']['status']);
        $this->assertNull($body['data']['result']['scoped_jwt']);
        $this->assertSame(7500, $body['data']['result']['usage_pct_bps']);
    }

    public function test_auth_guard_fails_closed_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/usage-gauge-widgets', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
