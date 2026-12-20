<?php

declare(strict_types=1);

namespace Tests\Production\Batch11;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Controllers\F53VirtualIbanReconcilerController;
use App\Production\Batch11\Repositories\F53VirtualIbanReconcilerRepository;
use App\Production\Batch11\Services\F53VirtualIbanReconcilerService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F53VirtualIbanReconcilerTest extends TestCase
{
    private Capsule $capsule;
    private F53VirtualIbanReconcilerController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f53_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f53_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f53_viewer_key_0003';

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
            'id' => 'key_f53_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f53_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f53_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F53VirtualIbanReconcilerService(new F53VirtualIbanReconcilerRepository(), $this->resilience);
        $this->controller = new F53VirtualIbanReconcilerController(new InvoiseAuthGuard(), $service);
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
            'bank_feed_tx_id' => 'obtx_20261219_001',
            'virtual_iban_or_ach_ref' => 'DE89370400440532013000',
            'currency' => 'EUR',
            'remittance_amount_cents' => 25000,
            'remittance_reference' => 'inv-2026/0042',
            'open_invoices' => [
                ['invoice_id' => 'inv_42', 'reference_code' => 'INV20260042', 'balance_due_cents' => 25000],
                ['invoice_id' => 'inv_43', 'reference_code' => 'INV20260043', 'balance_due_cents' => 40000],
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

    public function test_exact_match_auto_reconciles_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-exact-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('auto_reconciled', $body1['data']['status']);
        $this->assertSame('inv_42', $body1['data']['result']['matched_invoice_id']);
        $this->assertSame(110, $body1['data']['result']['match_score']);
        $this->assertSame(25000, $body1['data']['result']['cleared_cents']);
        $this->assertSame(0, $body1['data']['result']['remaining_balance_cents']);
        $this->assertSame(0, $body1['data']['result']['overpayment_cents']);
        $this->assertFalse($body1['data']['result']['partial_wire_cleared']);
        $this->assertFalse($body1['data']['result']['requires_human_review']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['reconciliation_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_fuzzy_partial_wire_and_overpayment_clearance(): void
    {
        $partialRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'remittance_amount_cents' => 15000,
            'remittance_reference' => 'WIRE PAYMENT FOR INV-2026-0042 ACH',
            'open_invoices' => [
                ['invoice_id' => 'inv_42', 'reference_code' => 'INV20260042', 'balance_due_cents' => 25000],
                ['invoice_id' => 'inv_99', 'reference_code' => 'INV99990099', 'balance_due_cents' => 15000],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-partial-001',
        ]));

        $this->assertSame(201, $partialRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $partialRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $partialBody */
        $partialBody = json_decode((string) $partialRes->getContent(), true);
        $this->assertSame('auto_reconciled', $partialBody['data']['status']);
        $this->assertSame('inv_42', $partialBody['data']['result']['matched_invoice_id']);
        $this->assertSame(85, $partialBody['data']['result']['match_score']);
        $this->assertSame(15000, $partialBody['data']['result']['cleared_cents']);
        $this->assertSame(10000, $partialBody['data']['result']['remaining_balance_cents']);
        $this->assertSame(0, $partialBody['data']['result']['overpayment_cents']);
        $this->assertTrue($partialBody['data']['result']['partial_wire_cleared']);
        $this->assertFalse($partialBody['data']['result']['requires_human_review']);

        $overpayRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'remittance_amount_cents' => 30000,
            'remittance_reference' => 'INV-2026-0042',
            'open_invoices' => [
                ['invoice_id' => 'inv_42', 'reference_code' => 'INV20260042', 'balance_due_cents' => 25000],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-overpay-001',
        ]));

        $this->assertSame(201, $overpayRes->getStatusCode());
        /** @var array<string, mixed> $overpayBody */
        $overpayBody = json_decode((string) $overpayRes->getContent(), true);
        $this->assertSame(25000, $overpayBody['data']['result']['cleared_cents']);
        $this->assertSame(0, $overpayBody['data']['result']['remaining_balance_cents']);
        $this->assertSame(5000, $overpayBody['data']['result']['overpayment_cents']);
        $this->assertFalse($overpayBody['data']['result']['partial_wire_cleared']);
    }

    public function test_ambiguous_and_unmatched_references_route_to_human_review_queue(): void
    {
        $ambiguousRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'remittance_reference' => 'BATCH INV2026',
            'remittance_amount_cents' => 50000,
            'open_invoices' => [
                ['invoice_id' => 'inv_42', 'reference_code' => 'INV20260042', 'balance_due_cents' => 25000],
                ['invoice_id' => 'inv_43', 'reference_code' => 'INV20260043', 'balance_due_cents' => 25000],
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-ambiguous-001',
        ]));

        $this->assertSame(201, $ambiguousRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $ambiguousRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $ambiguousBody */
        $ambiguousBody = json_decode((string) $ambiguousRes->getContent(), true);
        $this->assertSame('human_review_queue', $ambiguousBody['data']['status']);
        $this->assertTrue($ambiguousBody['data']['result']['requires_human_review']);
        $this->assertNull($ambiguousBody['data']['result']['matched_invoice_id']);
        $this->assertSame(0, $ambiguousBody['data']['result']['cleared_cents']);

        $unmatchedRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'remittance_reference' => 'UNKNOWN-LOCKBOX-MEMO',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-unmatched-001',
        ]));

        $this->assertSame(201, $unmatchedRes->getStatusCode());
        /** @var array<string, mixed> $unmatchedBody */
        $unmatchedBody = json_decode((string) $unmatchedRes->getContent(), true);
        $this->assertSame('human_review_queue', $unmatchedBody['data']['status']);
        $this->assertTrue($unmatchedBody['data']['result']['requires_human_review']);
        $this->assertNull($unmatchedBody['data']['result']['matched_invoice_id']);
    }

    public function test_invalid_remittance_payload_rejected_with_400(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-invalid-001',
        ];

        $badCurrency = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'currency' => 'EURO',
        ]), $headers));
        $this->assertSame(400, $badCurrency->getStatusCode());
        $this->assertStringContainsString('INVALID_CURRENCY', (string) $badCurrency->getContent());

        $badAmount = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'remittance_amount_cents' => 0,
        ]), $headers));
        $this->assertSame(400, $badAmount->getStatusCode());
        $this->assertStringContainsString('INVALID_REMITTANCE_AMOUNT', (string) $badAmount->getContent());

        $missingInvoices = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload([
            'open_invoices' => [],
        ]), $headers));
        $this->assertSame(400, $missingInvoices->getStatusCode());
        $this->assertStringContainsString('MISSING_OPEN_INVOICES', (string) $missingInvoices->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-crud-001',
        ]));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/virtual-iban-reconciler?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/virtual-iban-reconciler/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/virtual-iban-reconciler/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/virtual-iban-reconciler/' . $id, $this->validPayload([
            'expected_version' => 1,
            'remittance_amount_cents' => 20000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/virtual-iban-reconciler/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/virtual-iban-reconciler/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_queues_for_human_review_and_auth_guard_fails_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/virtual-iban-reconciler', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f53-degraded-001',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_human_review', $body['data']['status']);
        $this->assertTrue($body['data']['result']['requires_human_review']);
        $this->assertNull($body['data']['result']['matched_invoice_id']);
        $this->assertSame(0, $body['data']['result']['cleared_cents']);
    }
}
