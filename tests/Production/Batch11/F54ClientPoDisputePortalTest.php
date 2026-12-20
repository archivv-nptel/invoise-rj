<?php

declare(strict_types=1);

namespace Tests\Production\Batch11;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Controllers\F54ClientPoDisputePortalController;
use App\Production\Batch11\Repositories\F54ClientPoDisputePortalRepository;
use App\Production\Batch11\Services\F54ClientPoDisputePortalService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F54ClientPoDisputePortalTest extends TestCase
{
    private Capsule $capsule;
    private F54ClientPoDisputePortalController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f54_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f54_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f54_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch11-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('p', 32)));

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
        $batch11Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001101_create_prod_batch11_tables.php';
        $batch11Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f54_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f54_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f54_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F54ClientPoDisputePortalService(new F54ClientPoDisputePortalRepository(), $this->resilience);
        $this->controller = new F54ClientPoDisputePortalController(new InvoiseAuthGuard(), $service);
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
    private function validPoPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'internal.core.v1',
            'invoice_id' => 'inv_ent_2026_1001',
            'portal_scope' => 'po_upload',
            'magic_link_expires_at' => time() + 3600,
            'invoice_total_cents' => 120000,
            'currency' => 'USD',
            'po_number' => 'PO-ACME-2026-8841',
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validDisputePayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'internal.core.v1',
            'invoice_id' => 'inv_ent_2026_2002',
            'portal_scope' => 'line_dispute',
            'magic_link_expires_at' => time() + 3600,
            'invoice_total_cents' => 100000,
            'currency' => 'USD',
            'disputed_line_id' => 'line_item_04',
            'disputed_amount_cents' => 25000,
            'dispute_reason' => 'Duplicate seat count billed on November renewal.',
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

    public function test_po_upload_verifies_document_emits_hmac_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-po-001',
        ];

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validPoPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('portal_document_verified', $body1['data']['status']);
        $this->assertFalse($body1['data']['result']['requires_finance_approval']);
        $this->assertSame(120000, $body1['data']['result']['undisputed_collectible_cents']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $body1['data']['result']['portal_receipt_hmac']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validPoPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_w9_tax_doc_verifies_without_po_number(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', [
            'contract_version' => 'internal.core.v1',
            'invoice_id' => 'inv_ent_2026_1009',
            'portal_scope' => 'w9_tax_doc',
            'magic_link_expires_at' => time() + 1800,
            'invoice_total_cents' => 45000,
            'currency' => 'USD',
        ], [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-w9-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('portal_document_verified', $body['data']['status']);
        $this->assertFalse($body['data']['result']['requires_finance_approval']);
        $this->assertSame(45000, $body['data']['result']['undisputed_collectible_cents']);
    }

    public function test_line_dispute_auto_triage_and_finance_approval_gate(): void
    {
        // Under threshold and detailed reason -> auto triaged
        $autoRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validDisputePayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-dispute-auto',
        ]));
        $this->assertSame(201, $autoRes->getStatusCode());
        /** @var array<string, mixed> $autoBody */
        $autoBody = json_decode((string) $autoRes->getContent(), true);
        $this->assertSame('dispute_auto_triaged', $autoBody['data']['status']);
        $this->assertFalse($autoBody['data']['result']['requires_finance_approval']);
        $this->assertSame(75000, $autoBody['data']['result']['undisputed_collectible_cents']);

        // >= 50000 cents -> finance approval gate triggered
        $highRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validDisputePayload([
            'disputed_amount_cents' => 50000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-dispute-high',
        ]));
        $this->assertSame(201, $highRes->getStatusCode());
        /** @var array<string, mixed> $highBody */
        $highBody = json_decode((string) $highRes->getContent(), true);
        $this->assertSame('pending_finance_approval', $highBody['data']['status']);
        $this->assertTrue($highBody['data']['result']['requires_finance_approval']);
        $this->assertSame(50000, $highBody['data']['result']['undisputed_collectible_cents']);

        // Short reason (< 15 chars) -> anti-abuse finance approval gate triggered
        $shortRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validDisputePayload([
            'disputed_amount_cents' => 5000,
            'dispute_reason' => 'Too high',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-dispute-short',
        ]));
        $this->assertSame(201, $shortRes->getStatusCode());
        /** @var array<string, mixed> $shortBody */
        $shortBody = json_decode((string) $shortRes->getContent(), true);
        $this->assertSame('pending_finance_approval', $shortBody['data']['status']);
        $this->assertTrue($shortBody['data']['result']['requires_finance_approval']);
        $this->assertSame(95000, $shortBody['data']['result']['undisputed_collectible_cents']);
    }

    public function test_rejects_expired_magic_link_token_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validPoPayload([
            'magic_link_expires_at' => time() - 60,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-expired',
        ]));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('PORTAL_TOKEN_EXPIRED', (string) $res->getContent());
    }

    public function test_rejects_dispute_exceeding_invoice_total_with_400(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validDisputePayload([
            'invoice_total_cents' => 40000,
            'disputed_amount_cents' => 45000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-exceeds',
        ]));

        $this->assertSame(400, $res->getStatusCode());
        $this->assertStringContainsString('DISPUTE_EXCEEDS_INVOICE', (string) $res->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validPoPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/client-po-dispute-portal/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/client-po-dispute-portal/' . $id, $this->validPoPayload([
            'expected_version' => 7,
            'po_number' => 'PO-ACME-2026-9999',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/client-po-dispute-portal/' . $id, $this->validPoPayload([
            'expected_version' => 1,
            'po_number' => 'PO-ACME-2026-9999',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/client-po-dispute-portal/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/client-po-dispute-portal/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validPoPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validPoPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/client-po-dispute-portal', $this->validDisputePayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f54-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['requires_finance_approval']);
        $this->assertSame('degraded_manual_ticket', $body['data']['status']);
        $this->assertNotNull($body['data']['result']['manual_ar_ticket_id']);
    }
}
