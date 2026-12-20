<?php

declare(strict_types=1);

namespace Tests\Production\Batch14;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Controllers\F69ApPortalSubmissionController;
use App\Production\Batch14\Repositories\F69ApPortalSubmissionRepository;
use App\Production\Batch14\Services\F69ApPortalSubmissionService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F69ApPortalSubmissionTest extends TestCase
{
    private Capsule $capsule;
    private F69ApPortalSubmissionController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f69_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f69_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f69_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch14-test-signing-secret-0123456789abcdef');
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
        $batch14Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001401_create_prod_batch14_tables.php';
        $batch14Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f69_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f69_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f69_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F69ApPortalSubmissionService(new F69ApPortalSubmissionRepository(), $this->resilience);
        $this->controller = new F69ApPortalSubmissionController(new InvoiseAuthGuard(), $service);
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
            'invoice_id' => 'inv_ariba_001',
            'portal_network' => 'ariba',
            'protocol' => 'cxml',
            'po_number' => 'PO-2026-9941',
            'currency' => 'USD',
            'invoice_amount_cents' => 250000,
            'po_remaining_cents' => 500000,
            'vendor_network_id' => 'AN0149827361',
            'portal_schema_changed' => false,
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

    public function test_direct_cxml_ariba_submission_and_idempotent_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f69-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload(),
            $headers,
        ));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('ap_portal_submitted_ack_pending', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['first_pass_ack_eligible']);
        $this->assertFalse($body1['data']['result']['r15_fallback_routed']);
        $this->assertSame('cxml_direct', $body1['data']['result']['submission_channel']);
        $this->assertSame(20, $body1['data']['result']['estimated_dso_reduction_days']);
        $this->assertSame(250000, $body1['data']['result']['po_remaining_after_cents']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['envelope_sha256']));

        $res2 = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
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

    public function test_coupa_edi_810_direct_submission(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/enterprise-ap-portal-submission-ariba-coupa',
            $this->validPayload([
                'invoice_id' => 'inv_coupa_002',
                'portal_network' => 'coupa',
                'protocol' => 'edi_810',
                'invoice_amount_cents' => 500000,
                'po_remaining_cents' => 500000,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f69-coupa',
            ],
        ));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('ap_portal_submitted_ack_pending', $body['data']['status']);
        $this->assertSame('edi_810_direct', $body['data']['result']['submission_channel']);
        $this->assertSame(0, $body['data']['result']['po_remaining_after_cents']);
        $this->assertTrue($body['data']['result']['first_pass_ack_eligible']);
    }

    public function test_portal_schema_changed_routes_to_r15_headless_fallback(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload([
                'portal_schema_changed' => true,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f69-r15',
            ],
        ));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('r15_fallback_queued', $body['data']['status']);
        $this->assertFalse($body['data']['result']['first_pass_ack_eligible']);
        $this->assertTrue($body['data']['result']['r15_fallback_routed']);
        $this->assertSame('r15_headless_portal_fallback', $body['data']['result']['submission_channel']);
        $this->assertSame(20, $body['data']['result']['estimated_dso_reduction_days']);
    }

    public function test_rejects_po_amount_exceeded_and_invalid_portal_with_400(): void
    {
        $exceededRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload([
                'invoice_amount_cents' => 600000,
                'po_remaining_cents' => 500000,
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f69-po-exceeded',
            ],
        ));
        $this->assertSame(400, $exceededRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $exceededRes->headers->get('Cache-Control'));
        $this->assertStringContainsString('PO_MATCH_AMOUNT_EXCEEDED', (string) $exceededRes->getContent());

        $badPortalRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload([
                'portal_network' => 'unknown_portal',
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f69-bad-portal',
            ],
        ));
        $this->assertSame(400, $badPortalRes->getStatusCode());
        $this->assertStringContainsString('UNSUPPORTED_PORTAL_NETWORK', (string) $badPortalRes->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f69-crud',
            ],
        ));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/ap-portal-submission/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $idorRes->headers->get('Cache-Control'));

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/ap-portal-submission/' . $id,
            $this->validPayload(['expected_version' => 7]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/ap-portal-submission/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'portal_schema_changed' => true,
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame('r15_fallback_queued', $updated['data']['status']);
        $this->assertSame(2, $updated['data']['version']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/ap-portal-submission/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/ap-portal-submission/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_stages_locally(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f69-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_ap_staged', $body['data']['status']);
        $this->assertTrue($body['data']['result']['deferred_retry_staged']);
        $this->assertSame('local_deferred_staging', $body['data']['result']['submission_channel']);
    }

    public function test_auth_guard_fails_closed_on_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/ap-portal-submission',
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
            '/api/v2/invoise_rj/ap-portal-submission',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
