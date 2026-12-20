<?php

declare(strict_types=1);

namespace Tests\Production\Batch14;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Controllers\F67RegionalResidencyController;
use App\Production\Batch14\Repositories\F67RegionalResidencyRepository;
use App\Production\Batch14\Services\F67RegionalResidencyService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F67RegionalResidencyTest extends TestCase
{
    private Capsule $capsule;
    private F67RegionalResidencyController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f67_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f67_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f67_viewer_key_0003';
    private string $signingSecret = 'batch14-test-signing-secret-0123456789abcdef';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . $this->signingSecret);
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('r', 32)));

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
        $batch14Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001401_create_prod_batch14_tables.php';
        $batch14Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f67_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f67_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f67_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F67RegionalResidencyService(new F67RegionalResidencyRepository(), $this->resilience);
        $this->controller = new F67RegionalResidencyController(new InvoiseAuthGuard(), $service);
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
            'vault_record_id' => 'vr_eu_001',
            'data_region' => 'EU',
            'target_storage_region' => 'EU',
            'compliance_framework' => 'GDPR',
            'pii_payload' => 'customer_email=alice@example.eu;tax_id=DE123456789',
            'contains_raw_pan' => false,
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

    public function test_execute_vaults_pii_with_aes_256_gcm_and_zero_plaintext_leak(): void
    {
        $secretPlaintext = 'customer_email=alice@example.eu;tax_id=DE123456789';
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload([
            'pii_payload' => $secretPlaintext,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f67-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $rawContent = (string) $res->getContent();
        $this->assertStringNotContainsString($secretPlaintext, $rawContent);

        /** @var array<string, mixed> $body */
        $body = json_decode($rawContent, true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('pinned_and_encrypted', $body['data']['status']);

        /** @var array<string, mixed> $result */
        $result = $body['data']['result'];
        $this->assertSame('r08-kms-v1', $result['key_version']);
        $this->assertSame(0, $result['cross_region_pii_leaks']);
        $this->assertSame(
            hash('sha256', 'tenant-alpha|EU|vr_eu_001'),
            $result['anonymized_rollup_token'],
        );

        $derivedKey = hash('sha256', $this->signingSecret . '|tenant-alpha|EU', true);
        $decrypted = openssl_decrypt(
            (string) base64_decode((string) $result['ciphertext_b64'], true),
            'aes-256-gcm',
            $derivedKey,
            OPENSSL_RAW_DATA,
            (string) base64_decode((string) $result['iv_b64'], true),
            (string) base64_decode((string) $result['auth_tag_b64'], true),
        );
        $this->assertSame($secretPlaintext, $decrypted);

        $dbRow = $this->capsule->table('invoise_rj_regional_residency_f67')
            ->where('id', (string) $body['data']['id'])
            ->first();
        $this->assertNotNull($dbRow);
        $this->assertStringNotContainsString($secretPlaintext, (string) $dbRow->result_json);
        $this->assertStringNotContainsString($secretPlaintext, (string) $dbRow->payload_json);
    }

    public function test_idempotent_replay_returns_200_with_same_record(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f67-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);

        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_cross_region_pii_residency_violation_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload([
            'data_region' => 'EU',
            'target_storage_region' => 'US',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f67-cross-region',
        ]));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('CROSS_REGION_PII_RESIDENCY_VIOLATION', (string) $res->getContent());
    }

    public function test_rejects_raw_pan_under_pci_saq_a_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload([
            'compliance_framework' => 'PCI_SAQ_A',
            'contains_raw_pan' => true,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f67-raw-pan',
        ]));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        $this->assertStringContainsString('PCI_SAQ_A_RAW_PAN_FORBIDDEN', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f67-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/regional-residency/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/regional-residency/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/regional-residency/' . $id, $this->validPayload([
            'expected_version' => 1,
            'data_region' => 'IN',
            'target_storage_region' => 'IN',
            'compliance_framework' => 'DPDP',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $updRes->headers->get('Cache-Control'));

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/regional-residency/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/regional-residency/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_persists_anonymized_rollup_token_only_without_encrypted_blob(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f67-degraded',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_anon_aggregate_only', $body['data']['status']);

        /** @var array<string, mixed> $result */
        $result = $body['data']['result'];
        $this->assertArrayNotHasKey('ciphertext_b64', $result);
        $this->assertArrayNotHasKey('iv_b64', $result);
        $this->assertArrayNotHasKey('auth_tag_b64', $result);
        $this->assertSame(0, $result['cross_region_pii_leaks']);
        $this->assertSame(hash('sha256', 'tenant-alpha|EU|vr_eu_001'), $result['anonymized_rollup_token']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/regional-residency', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
    }
}
