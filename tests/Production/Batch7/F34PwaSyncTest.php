<?php

declare(strict_types=1);

namespace Tests\Production\Batch7;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Controllers\F34PwaSyncController;
use App\Production\Batch7\Repositories\F34PwaSyncRepository;
use App\Production\Batch7\Services\F34PwaSyncService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class F34PwaSyncTest extends TestCase
{
    private Capsule $capsule;
    private F34PwaSyncController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f34_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f34_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f34_viewer_key_0003';
    private string $encryptionKey = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->encryptionKey = 'base64:' . base64_encode(str_repeat('p', 32));
        putenv('INVOISE_SIGNING_SECRET=batch7-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=' . $this->encryptionKey);

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $app = new \Illuminate\Foundation\Application();
        $app->instance('db', $this->capsule->getDatabaseManager());
        $app->instance('db.schema', $this->capsule->schema());
        Facade::setFacadeApplication($app);
        Facade::clearResolvedInstances();

        $apiKeysMigration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000001_create_invoise_api_keys_table.php';
        $apiKeysMigration->up();
        $batch1Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000101_create_prod_batch1_tables.php';
        $batch1Migration->up();
        $batch7Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000701_create_prod_batch7_tables.php';
        $batch7Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f34_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f34_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f34_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F34PwaSyncService(new F34PwaSyncRepository(), $this->resilience);
        $this->controller = new F34PwaSyncController(new InvoiseAuthGuard(), $service);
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
            'device_id' => 'dev-pwa-pixel9-01',
            'storage_engine' => 'opfs',
            'client_cursor' => 10,
            'mutations' => [
                [
                    'mutation_id' => 'mut-001',
                    'entity_type' => 'invoice',
                    'entity_id' => 'inv_1001',
                    'op' => 'create',
                    'client_lamport_ts' => 41,
                ],
                [
                    'mutation_id' => 'mut-002',
                    'entity_type' => 'invoice',
                    'entity_id' => 'inv_1001',
                    'op' => 'update',
                    'client_lamport_ts' => 42,
                ],
                [
                    'mutation_id' => 'mut-001',
                    'entity_type' => 'invoice',
                    'entity_id' => 'inv_1001',
                    'op' => 'create',
                    'client_lamport_ts' => 41,
                ],
            ],
            'push_subscription' => [
                'endpoint' => 'https://fcm.googleapis.com/fcm/send/sample-sub-token-001',
                'p256dh_key' => 'BLsSuperSecretPlaintextP256dhKeyValue999',
                'auth_secret' => 'SuperSecretPlaintextAuthToken888',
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

    public function test_execute_reconciles_opfs_queue_vaults_push_keys_and_prevents_plaintext_leak(): void
    {
        $rawP256dh = 'BLsSuperSecretPlaintextP256dhKeyValue999';
        $rawAuth = 'SuperSecretPlaintextAuthToken888';

        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-happy-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $rawResponse = (string) $res->getContent();
        $this->assertStringNotContainsString($rawP256dh, $rawResponse);
        $this->assertStringNotContainsString($rawAuth, $rawResponse);

        /** @var array<string, mixed> $body */
        $body = json_decode($rawResponse, true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('synced', $body['data']['status']);
        $this->assertSame(F34PwaSyncService::EVENT_TYPE, $body['event']['type']);
        $this->assertSame(2, $body['data']['result']['unique_applied_count']);
        $this->assertSame(1, $body['data']['result']['deduplicated_count']);
        $this->assertSame(12, $body['data']['result']['next_cursor']);
        $this->assertSame(64, strlen((string) $body['data']['result']['sync_state_sha256']));
        $this->assertTrue($body['data']['result']['push_vaulted']);
        $this->assertTrue($body['data']['result']['push_dispatched']);
        $this->assertNotEmpty($body['data']['result']['push_key_fingerprint']);
        $this->assertGreaterThanOrEqual(95, $body['data']['result']['lighthouse_pwa']['score']);
        $this->assertTrue($body['data']['result']['lighthouse_pwa']['sla_met']);

        $row = $this->capsule->table('invoise_rj_mobile_sync_cursors_f34')
            ->where('id', (string) $body['data']['id'])
            ->first();
        $this->assertNotNull($row);
        $this->assertStringNotContainsString($rawP256dh, (string) $row->payload_json);
        $this->assertStringNotContainsString($rawAuth, (string) $row->payload_json);
        $this->assertStringNotContainsString($rawP256dh, (string) $row->result_json);
        $this->assertStringNotContainsString($rawAuth, (string) $row->result_json);

        /** @var array<string, mixed> $storedPayload */
        $storedPayload = json_decode((string) $row->payload_json, true);
        $envelope = (string) $storedPayload['push_subscription_meta']['vault_envelope'];
        $decrypted = InvoiseCrypto::decryptAes256Gcm($envelope, $this->encryptionKey, 'tenant-alpha');
        $this->assertStringContainsString($rawP256dh, $decrypted);
        $this->assertStringContainsString($rawAuth, $decrypted);

        $this->expectException(RuntimeException::class);
        InvoiseCrypto::decryptAes256Gcm($envelope, $this->encryptionKey, 'tenant-beta');
    }

    public function test_rejects_insecure_and_ssrf_push_endpoints_with_400(): void
    {
        $blockedEndpoints = [
            'http://fcm.googleapis.com/fcm/send/insecure',
            'https://localhost/push/callback',
            'https://127.0.0.1/push/callback',
            'https://169.254.169.254/latest/meta-data',
        ];

        foreach ($blockedEndpoints as $idx => $endpoint) {
            $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload([
                'push_subscription' => [
                    'endpoint' => $endpoint,
                    'p256dh_key' => 'key_' . $idx,
                    'auth_secret' => 'auth_' . $idx,
                ],
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f34-ssrf-' . $idx,
            ]));

            $this->assertSame(400, $res->getStatusCode());
            $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
            $this->assertStringContainsString('INVALID_PUSH_ENDPOINT', (string) $res->getContent());
        }
    }

    public function test_rejects_invalid_storage_engine_negative_cursor_and_empty_mutations(): void
    {
        $badEngine = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload([
            'storage_engine' => 'localstorage',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-bad-engine',
        ]));
        $this->assertSame(400, $badEngine->getStatusCode());

        $badCursor = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload([
            'client_cursor' => -5,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-bad-cursor',
        ]));
        $this->assertSame(400, $badCursor->getStatusCode());

        $emptyMutations = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload([
            'mutations' => [],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-empty-mut',
        ]));
        $this->assertSame(400, $emptyMutations->getStatusCode());
    }

    public function test_idempotent_replay_returns_200_with_same_record(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-replay-001',
        ];

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload([
            'storage_engine' => 'indexeddb',
            'push_subscription' => null,
        ]), $headers));
        $this->assertSame(201, $res1->getStatusCode());

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertFalse($body1['data']['result']['push_vaulted']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload([
            'storage_engine' => 'indexeddb',
            'push_subscription' => null,
        ]), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-crud-001',
        ]));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/pwa-sync/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorRes->headers->get('Cache-Control'));

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/pwa-sync/' . $id, $this->validPayload([
            'expected_version' => 99,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());
        $this->assertStringContainsString('VERSION_CONFLICT', (string) $staleRes->getContent());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/pwa-sync/' . $id, $this->validPayload([
            'expected_version' => 1,
            'client_cursor' => 20,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(22, $updated['data']['result']['next_cursor']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/pwa-sync/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/pwa-sync/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_checkpoints_cursor_without_push_dispatch(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);

        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f34-degraded-001',
        ]));

        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_cursor_only', $body['data']['status']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertFalse($body['data']['result']['push_dispatched']);
        $this->assertTrue($body['data']['result']['push_vaulted']);
        $this->assertSame(12, $body['data']['result']['next_cursor']);
    }

    public function test_auth_guard_fail_closed_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/pwa-sync', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
