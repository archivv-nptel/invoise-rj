<?php

declare(strict_types=1);

namespace Tests\Production\Batch8;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Controllers\F40PlatformIntegrationController;
use App\Production\Batch8\Repositories\F40PlatformIntegrationRepository;
use App\Production\Batch8\Services\F40PlatformIntegrationService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F40PlatformIntegrationTest extends TestCase
{
    private Capsule $capsule;
    private F40PlatformIntegrationController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f40_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f40_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f40_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch8-test-signing-secret-0123456789abcdef');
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
        $batch8Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000801_create_prod_batch8_tables.php';
        $batch8Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f40_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f40_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f40_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F40PlatformIntegrationService(new F40PlatformIntegrationRepository(), $this->resilience);
        $this->controller = new F40PlatformIntegrationController(new InvoiseAuthGuard(), $service);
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
            'contract_version' => F40PlatformIntegrationService::CONTRACT_VERSION,
            'platform_id' => F40PlatformIntegrationService::PLATFORM_ID,
            'participating_repos' => ['R12', 'R20', 'R26'],
            'zed_token' => 'zed_tok_p1_0123456789abcdef',
            'credit_rollover_cents' => 25000,
            'secondary_seat_fee_cents' => 0,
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

    public function test_execute_binds_p1_platform_with_rollover_and_hop_sla(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-happy-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame(F40PlatformIntegrationService::STATUS_INTEGRATED, $body['data']['status']);
        $this->assertFalse($body['data']['degraded_fallback_used']);
        $this->assertSame(100, $body['data']['result']['credit_rollover']['l1_to_l2_rollover_percent']);
        $this->assertSame(25000, $body['data']['result']['credit_rollover']['credit_rollover_cents']);
        $this->assertSame(0, $body['data']['result']['credit_rollover']['secondary_seat_fee_cents']);
        $this->assertTrue($body['data']['result']['cross_repo_trace']['standalone_guarantee']);
        $this->assertSame(64, strlen((string) $body['data']['result']['cross_repo_trace']['binding_hmac_sha256']));
        $this->assertTrue($body['data']['result']['sla']['sla_met']);
        $this->assertLessThan(25, (int) $body['data']['result']['sla']['hop_overhead_ms']);
        $this->assertSame(F40PlatformIntegrationService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_rejects_unknown_participating_repo_and_non_zero_secondary_seat_fee(): void
    {
        $unknownRepo = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(['participating_repos' => ['R20', 'R99']]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-bad-repo',
            ],
        ));
        $this->assertSame(400, $unknownRepo->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unknownRepo->headers->get('Cache-Control'));
        /** @var array<string, mixed> $unknownRepoBody */
        $unknownRepoBody = json_decode((string) $unknownRepo->getContent(), true);
        $this->assertSame('UNKNOWN_PARTICIPATING_REPO', $unknownRepoBody['error']['code']);

        $nonZeroFee = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(['secondary_seat_fee_cents' => 4900]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-bad-fee',
            ],
        ));
        $this->assertSame(400, $nonZeroFee->getStatusCode());
        /** @var array<string, mixed> $nonZeroFeeBody */
        $nonZeroFeeBody = json_decode((string) $nonZeroFee->getContent(), true);
        $this->assertSame('INVALID_SECONDARY_SEAT_FEE', $nonZeroFeeBody['error']['code']);
    }

    public function test_rejects_invalid_platform_id_empty_zed_token_and_negative_rollover(): void
    {
        $badPlatform = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(['platform_id' => 'p9-unknown-os']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-bad-platform',
            ],
        ));
        $this->assertSame(400, $badPlatform->getStatusCode());

        $emptyZed = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(['zed_token' => '   ']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-empty-zed',
            ],
        ));
        $this->assertSame(400, $emptyZed->getStatusCode());

        $negRollover = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(['credit_rollover_cents' => -10]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-neg-rollover',
            ],
        ));
        $this->assertSame(400, $negRollover->getStatusCode());
    }

    public function test_idempotent_replay_returns_200_with_existing_record(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f40-replay-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', F40PlatformIntegrationService::SOURCE, $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/final-platform-integration', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_optimistic_locking_returns_409_on_stale_version_and_200_on_match(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-lock-001',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            F40PlatformIntegrationService::SOURCE . '/' . $id,
            $this->validPayload(['expected_version' => 9]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            F40PlatformIntegrationService::SOURCE . '/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'participating_repos' => ['R12', 'R18', 'R20', 'R26'],
                'credit_rollover_cents' => 30000,
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(30000, $updated['data']['result']['credit_rollover']['credit_rollover_cents']);
    }

    public function test_cross_tenant_idor_returns_404_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-idor-001',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest(
            'GET',
            F40PlatformIntegrationService::SOURCE . '/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorShow->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();

        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            F40PlatformIntegrationService::SOURCE . '/' . $id,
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
            F40PlatformIntegrationService::SOURCE . '/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());

        $listRes = $this->controller->index($this->makeRequest(
            'GET',
            F40PlatformIntegrationService::SOURCE . '?limit=10',
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ));
        $this->assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(0, $listBody['count']);
    }

    public function test_degraded_circuit_breaker_activates_standalone_fallback(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);

        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f40-degraded-001',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertSame(F40PlatformIntegrationService::STATUS_DEGRADED, $body['data']['status']);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['resilience']['standalone_fallback_active']);
        $this->assertSame(F40PlatformIntegrationService::DEGRADED_ERROR_CODE, $body['data']['result']['resilience']['error_code']);
        $this->assertLessThan(500, (int) $body['data']['latency_ms']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            F40PlatformIntegrationService::SOURCE,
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
            F40PlatformIntegrationService::SOURCE,
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
