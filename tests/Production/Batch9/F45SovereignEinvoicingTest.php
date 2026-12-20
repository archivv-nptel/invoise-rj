<?php

declare(strict_types=1);

namespace Tests\Production\Batch9;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Controllers\F45SovereignEinvoicingController;
use App\Production\Batch9\Repositories\F45SovereignEinvoicingRepository;
use App\Production\Batch9\Services\F45SovereignEinvoicingService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F45SovereignEinvoicingTest extends TestCase
{
    private Capsule $capsule;
    private F45SovereignEinvoicingController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f45_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f45_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f45_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch9-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('i', 32)));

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
        $batch9Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000901_create_prod_batch9_tables.php';
        $batch9Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f45_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f45_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f45_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F45SovereignEinvoicingService(new F45SovereignEinvoicingRepository(), $this->resilience);
        $this->controller = new F45SovereignEinvoicingController(new InvoiseAuthGuard(), $service);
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
    private function validZatcaPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'internal.core.v1',
            'invoice_number' => 'INV-ZATCA-2026-0001',
            'scheme' => 'sa_zatca_phase2',
            'seller_tax_id' => '310122393500003',
            'buyer_tax_id' => '300000000000003',
            'seller_name' => 'Meridian Arabia LLC',
            'buyer_name' => 'Riyadh Trading Co',
            'issue_date' => '2026-12-19',
            'currency' => 'SAR',
            'subtotal_cents' => 10000,
            'tax_cents' => 1500,
            'total_cents' => 11500,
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

    public function test_execute_clears_zatca_phase2_invoice_with_ubl_xml_irn_qr_tlv_and_signature(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f45-zatca-001',
        ];
        $res = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload(), $headers),
        );
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('cleared', $body['data']['status']);
        $this->assertFalse($body['data']['degraded_fallback_used']);
        $this->assertSame(F45SovereignEinvoicingService::EVENT_TYPE, $body['event']['type']);

        /** @var array<string, mixed> $result */
        $result = $body['data']['result'];
        $this->assertSame('SA', $result['jurisdiction']);
        $this->assertSame('sa_zatca_phase2', $result['scheme']);
        $this->assertFalse($result['queued_for_clearance']);
        $this->assertSame(64, strlen((string) $result['irn']));
        $this->assertSame(64, strlen((string) $result['xml_sha256']));
        $this->assertSame(64, strlen((string) $result['clearance_signature']));
        $this->assertSame(hash('sha256', (string) $result['ubl_xml']), $result['xml_sha256']);
        $this->assertStringContainsString('<cbc:UBLVersionID>2.1</cbc:UBLVersionID>', (string) $result['ubl_xml']);
        $this->assertStringContainsString('<cbc:PayableAmount currencyID="SAR">115.00</cbc:PayableAmount>', (string) $result['ubl_xml']);

        $decodedQr = base64_decode((string) $result['qr_tlv_base64'], true);
        $this->assertIsString($decodedQr);
        $this->assertStringContainsString('Meridian Arabia LLC', $decodedQr);
        $this->assertStringContainsString('310122393500003', $decodedQr);
        $this->assertStringContainsString('115.00', $decodedQr);
    }

    public function test_execute_clears_gstn_irn_and_peppol_ubl_and_replays_idempotently(): void
    {
        $gstnHeaders = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f45-gstn-001',
        ];
        $gstnPayload = $this->validZatcaPayload([
            'invoice_number' => 'INV-IN-2026-0042',
            'scheme' => 'in_gstn_irn',
            'seller_tax_id' => '27AAPFU0939F1ZV',
            'buyer_tax_id' => '29GGGGG1314R9Z6',
            'currency' => 'INR',
            'subtotal_cents' => 250000,
            'tax_cents' => 45000,
            'total_cents' => 295000,
        ]);

        $res1 = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $gstnPayload, $gstnHeaders),
        );
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertSame('IN', $body1['data']['result']['jurisdiction']);

        $res2 = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $gstnPayload, $gstnHeaders),
        );
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);

        $peppolRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload([
                'invoice_number' => 'INV-PEPPOL-009',
                'scheme' => 'peppol_ubl_2_1',
                'seller_tax_id' => 'NL123456789B01',
                'buyer_tax_id' => 'DE999999999',
                'currency' => 'EUR',
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-peppol-001',
            ]),
        );
        $this->assertSame(201, $peppolRes->getStatusCode());
        /** @var array<string, mixed> $peppolBody */
        $peppolBody = json_decode((string) $peppolRes->getContent(), true);
        $this->assertSame('PEPPOL', $peppolBody['data']['result']['jurisdiction']);
    }

    public function test_xml_escaping_prevents_injection_in_ubl_envelope(): void
    {
        $res = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload([
                'seller_name' => 'Acme & Sons <script>"alert(1)"</script>',
                'buyer_name' => "O'Reilly & Co",
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-escape-001',
            ]),
        );
        $this->assertSame(201, $res->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $xml = (string) $body['data']['result']['ubl_xml'];
        $this->assertStringNotContainsString('<script>', $xml);
        $this->assertStringContainsString('Acme &amp; Sons &lt;script&gt;&quot;alert(1)&quot;&lt;/script&gt;', $xml);
        $this->assertStringContainsString('O&apos;Reilly &amp; Co', $xml);
    }

    public function test_rejects_tax_total_mismatch_unsupported_scheme_and_invalid_tax_ids(): void
    {
        $mismatchRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload([
                'subtotal_cents' => 10000,
                'tax_cents' => 1500,
                'total_cents' => 11501,
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-mismatch',
            ]),
        );
        $this->assertSame(400, $mismatchRes->getStatusCode());
        $this->assertStringContainsString('TAX_TOTAL_MISMATCH', (string) $mismatchRes->getContent());

        $badSchemeRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload([
                'scheme' => 'legacy_paper_fax',
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-scheme',
            ]),
        );
        $this->assertSame(400, $badSchemeRes->getStatusCode());

        $badGstinRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload([
                'scheme' => 'in_gstn_irn',
                'seller_tax_id' => 'INVALID-GSTIN',
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-gstin',
            ]),
        );
        $this->assertSame(400, $badGstinRes->getStatusCode());

        $badZatcaRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload([
                'scheme' => 'sa_zatca_phase2',
                'seller_tax_id' => '110122393500009',
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-zatca-bad',
            ]),
        );
        $this->assertSame(400, $badZatcaRes->getStatusCode());
    }

    public function test_list_get_optimistic_locking_409_and_cross_tenant_idor_404(): void
    {
        $createRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload(), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-crud',
            ]),
        );
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index(
            $this->makeRequest('GET', '/api/v2/invoise_rj/einvoicing-clearance', [], [
                'Authorization' => 'Bearer ' . $this->tokenA,
            ]),
        );
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $listBody */
        $listBody = json_decode((string) $listRes->getContent(), true);
        $this->assertSame(1, $listBody['count']);

        $idorRes = $this->controller->show(
            $this->makeRequest('GET', '/api/v2/invoise_rj/einvoicing-clearance/' . $id, [], [
                'Authorization' => 'Bearer ' . $this->tokenB,
            ]),
            $id,
        );
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update(
            $this->makeRequest('PUT', '/api/v2/invoise_rj/einvoicing-clearance/' . $id, $this->validZatcaPayload([
                'expected_version' => 7,
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
            ]),
            $id,
        );
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update(
            $this->makeRequest('PUT', '/api/v2/invoise_rj/einvoicing-clearance/' . $id, $this->validZatcaPayload([
                'expected_version' => 1,
                'subtotal_cents' => 20000,
                'tax_cents' => 3000,
                'total_cents' => 23000,
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
            ]),
            $id,
        );
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updBody */
        $updBody = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updBody['data']['version']);
        $this->assertSame(23000, $updBody['data']['result']['total_cents']);
    }

    public function test_delete_soft_deletes_without_ledger_refund_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload(), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-del',
            ]),
        );
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $this->assertGreaterThan(0, $ledgerBefore);

        $delRes = $this->controller->destroy(
            $this->makeRequest('DELETE', '/api/v2/invoise_rj/einvoicing-clearance/' . $id, [], [
                'Authorization' => 'Bearer ' . $this->tokenA,
            ]),
            $id,
        );
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDelGet = $this->controller->show(
            $this->makeRequest('GET', '/api/v2/invoise_rj/einvoicing-clearance/' . $id, [], [
                'Authorization' => 'Bearer ' . $this->tokenA,
            ]),
            $id,
        );
        $this->assertSame(404, $afterDelGet->getStatusCode());

        $afterDelUpdate = $this->controller->update(
            $this->makeRequest('PUT', '/api/v2/invoise_rj/einvoicing-clearance/' . $id, $this->validZatcaPayload([
                'expected_version' => 1,
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
            ]),
            $id,
        );
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_gateway_queues_for_async_clearance_fallback(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload(), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f45-degraded',
            ]),
        );
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_queued_clearance', $body['data']['status']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['queued_for_clearance']);
        $this->assertSame('queued_async_retry', $body['data']['result']['clearance_queue_status']);
    }

    public function test_auth_guard_fail_closed_401_and_403(): void
    {
        $unauth = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload(), [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Roles' => 'admin',
            ]),
        );
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute(
            $this->makeRequest('POST', '/api/v2/invoise_rj/einvoicing-clearance', $this->validZatcaPayload(), [
                'Authorization' => 'Bearer ' . $this->viewerToken,
            ]),
        );
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
