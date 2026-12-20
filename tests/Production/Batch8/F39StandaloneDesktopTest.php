<?php

declare(strict_types=1);

namespace Tests\Production\Batch8;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Controllers\F39StandaloneDesktopController;
use App\Production\Batch8\Repositories\F39StandaloneDesktopRepository;
use App\Production\Batch8\Services\F39StandaloneDesktopService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F39StandaloneDesktopTest extends TestCase
{
    private Capsule $capsule;
    private F39StandaloneDesktopController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f39_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f39_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f39_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch8-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('d', 32)));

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
            'id' => 'key_f39_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f39_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f39_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F39StandaloneDesktopService(new F39StandaloneDesktopRepository(), $this->resilience);
        $this->controller = new F39StandaloneDesktopController(new InvoiseAuthGuard(), $service);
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
            'contract_version' => 'contracts.desktop.shell.v1',
            'device_id' => 'ws-desktop-mac-01',
            'os_platform' => 'macos-14',
            'last_seq' => 10,
            'air_gapped_mode' => false,
            'cold_launch_ms' => 840,
            'idle_ram_mb' => 132,
            'updater_artifact_sha256' => str_repeat('b', 64),
            'pending_ops' => [
                ['op_id' => 'op-001', 'entity' => 'invoice', 'seq' => 11, 'action' => 'upsert'],
                ['op_id' => 'op-002', 'entity' => 'customer', 'seq' => 12, 'action' => 'upsert'],
                ['op_id' => 'op-001', 'entity' => 'invoice', 'seq' => 11, 'action' => 'upsert'],
                ['op_id' => 'op-003', 'entity' => 'ledger', 'seq' => 9, 'action' => 'delete'],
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

    public function test_execute_reconciles_deltas_deduplicates_detects_conflicts_and_verifies_sla(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-delta-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('synced', $body['data']['status']);
        $this->assertSame(F39StandaloneDesktopService::EVENT_TYPE, $body['event']['type']);

        $recon = $body['data']['result']['reconciliation'];
        $this->assertSame('delta_reconciled', $recon['mode']);
        $this->assertTrue($recon['cloud_push_performed']);
        $this->assertSame(10, $recon['last_seq']);
        $this->assertSame(12, $recon['next_seq']);
        $this->assertSame(4, $recon['total_ops_received']);
        $this->assertSame(2, $recon['applied_count']);
        $this->assertSame(1, $recon['duplicates_skipped']);
        $this->assertSame(1, $recon['conflict_count']);
        $this->assertSame(['op-001', 'op-002'], $recon['applied_op_ids']);
        $this->assertSame('op-003', $recon['conflicts'][0]['op_id']);

        $sla = $body['data']['result']['sla'];
        $this->assertTrue($sla['cold_launch_sla_met']);
        $this->assertTrue($sla['idle_ram_sla_met']);
        $this->assertTrue($sla['sla_met']);
    }

    public function test_keychain_token_vaulted_with_aes256_gcm_without_plaintext_leak(): void
    {
        $rawSecret = 'sk_hw_keychain_ultra_secret_token_998877';

        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(['keychain_token' => $rawSecret]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-vault-001',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $responseJson = (string) $res->getContent();
        $this->assertStringNotContainsString($rawSecret, $responseJson);

        /** @var array<string, mixed> $body */
        $body = json_decode($responseJson, true);
        $keychain = $body['data']['result']['keychain'];
        $this->assertTrue($keychain['keychain_vaulted']);
        $this->assertNotEmpty($keychain['keychain_fingerprint']);
        $this->assertSame('AES-256-GCM', $keychain['cipher']);
        $this->assertTrue($keychain['aad_bound_tenant']);

        $row = $this->capsule->table('invoise_rj_desktop_sync_state_f39')
            ->where('id', $body['data']['id'])
            ->first();
        $this->assertNotNull($row);
        $this->assertStringNotContainsString($rawSecret, (string) $row->payload_json);
        $this->assertStringNotContainsString($rawSecret, (string) $row->result_json);
    }

    public function test_rejects_unsupported_os_and_bad_updater_digest(): void
    {
        $badOs = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(['os_platform' => 'templeos-5']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-bad-os',
            ],
        ));
        $this->assertSame(400, $badOs->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $badOs->headers->get('Cache-Control'));

        $badDigest = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(['updater_artifact_sha256' => 'not-a-sha256-digest']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-bad-digest',
            ],
        ));
        $this->assertSame(400, $badDigest->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $badDigest->headers->get('Cache-Control'));
    }

    public function test_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f39-replay-001',
        ];

        $res1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(),
            $headers,
        ));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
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

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-crud-001',
            ],
        ));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/standalone-desktop/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorRes->headers->get('Cache-Control'));

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/standalone-desktop/' . $id,
            $this->validPayload(['expected_version' => 9]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $staleRes->headers->get('Cache-Control'));

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/standalone-desktop/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'os_platform' => 'ubuntu-24.04',
                'last_seq' => 12,
                'pending_ops' => [
                    ['op_id' => 'op-010', 'entity' => 'invoice', 'seq' => 13, 'action' => 'upsert'],
                ],
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(13, $updated['data']['result']['reconciliation']['next_seq']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant-alpha')
            ->count();

        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/standalone-desktop/' . $id,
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

        $afterDel = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/standalone-desktop/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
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
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-degraded-001',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_offline_checkpoint', $body['data']['status']);
        $this->assertSame('local_offline_checkpoint', $body['data']['result']['reconciliation']['mode']);
        $this->assertFalse($body['data']['result']['reconciliation']['cloud_push_performed']);
    }

    public function test_sla_breach_flagged_when_cold_launch_or_ram_exceeds_threshold(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/standalone-desktop',
            $this->validPayload([
                'cold_launch_ms' => 1650,
                'idle_ram_mb' => 210,
                'os_platform' => 'windows-11',
                'air_gapped_mode' => true,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f39-sla-breach',
            ],
        ));

        $this->assertSame(201, $res->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['data']['result']['sla']['cold_launch_sla_met']);
        $this->assertFalse($body['data']['result']['sla']['idle_ram_sla_met']);
        $this->assertFalse($body['data']['result']['sla']['sla_met']);
        $this->assertSame('air_gapped_local_reconcile', $body['data']['result']['reconciliation']['mode']);
        $this->assertFalse($body['data']['result']['reconciliation']['cloud_push_performed']);
    }
}
