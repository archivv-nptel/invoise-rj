<?php

declare(strict_types=1);

namespace Tests\Production\Batch13;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Controllers\F63InvoiceFinancingController;
use App\Production\Batch13\Repositories\F63InvoiceFinancingRepository;
use App\Production\Batch13\Services\F63InvoiceFinancingService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F63InvoiceFinancingTest extends TestCase
{
    private Capsule $capsule;
    private F63InvoiceFinancingController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f63_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f63_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f63_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch13-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('f', 32)));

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
        $batch13Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001301_create_prod_batch13_tables.php';
        $batch13Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f63_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f63_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f63_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F63InvoiceFinancingService(new F63InvoiceFinancingRepository(), $this->resilience);
        $this->controller = new F63InvoiceFinancingController(new InvoiseAuthGuard(), $service);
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
            'invoice_id' => 'inv_fin_2026_001',
            'buyer_entity_id' => 'buyer_ent_acme_01',
            'partner_id' => 'partner_factor_eu_01',
            'currency' => 'USD',
            'invoice_amount_cents' => 100000,
            'net_terms_days' => 60,
            'buyer_credit_score' => 720,
            'advance_rate_bps' => 8500,
            'partner_fee_bps' => 250,
            'merchant_consent_granted' => true,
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

    public function test_execute_approves_24h_payout_with_partner_underwritten_math_and_replays(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-001',
        ];

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('approved_24h_payout', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['approved']);
        $this->assertTrue($body1['data']['result']['partner_underwritten']);
        $this->assertSame(0, $body1['data']['result']['platform_default_liability_cents']);
        $this->assertSame(85000, $body1['data']['result']['advance_cents']);
        $this->assertSame(2500, $body1['data']['result']['partner_fee_cents']);
        $this->assertSame(82500, $body1['data']['result']['net_instant_payout_cents']);
        $this->assertSame(15000, $body1['data']['result']['reserve_holdback_cents']);
        $this->assertSame(24, $body1['data']['result']['payout_sla_hours']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['underwriting_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_low_buyer_credit_score_declines_without_payout(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload([
            'buyer_credit_score' => 579,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-low-credit',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('declined_credit_risk', $body['data']['status']);
        $this->assertFalse($body['data']['result']['approved']);
        $this->assertTrue($body['data']['result']['partner_underwritten']);
        $this->assertSame(0, $body['data']['result']['platform_default_liability_cents']);
        $this->assertSame(0, $body['data']['result']['net_instant_payout_cents']);
        $this->assertSame(100000, $body['data']['result']['reserve_holdback_cents']);
        $this->assertNull($body['data']['result']['payout_sla_hours']);
        $this->assertSame(64, strlen((string) $body['data']['result']['underwriting_sha256']));
    }

    public function test_rejects_missing_or_false_merchant_consent_with_400(): void
    {
        $falseRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload([
            'merchant_consent_granted' => false,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-no-consent-1',
        ]));
        $this->assertSame(400, $falseRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $falseRes->headers->get('Cache-Control'));
        $this->assertStringContainsString('FINANCING_CONSENT_REQUIRED', (string) $falseRes->getContent());

        $payloadWithoutConsent = $this->validPayload();
        unset($payloadWithoutConsent['merchant_consent_granted']);

        $missingRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $payloadWithoutConsent, [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-no-consent-2',
        ]));
        $this->assertSame(400, $missingRes->getStatusCode());
        $this->assertStringContainsString('FINANCING_CONSENT_REQUIRED', (string) $missingRes->getContent());
    }

    public function test_rejects_out_of_bounds_parameters_with_400(): void
    {
        $badTerms = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload([
            'net_terms_days' => 10,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-bad-terms',
        ]));
        $this->assertSame(400, $badTerms->getStatusCode());

        $badAdvance = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload([
            'advance_rate_bps' => 9800,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-bad-advance',
        ]));
        $this->assertSame(400, $badAdvance->getStatusCode());

        $badFee = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload([
            'partner_fee_bps' => 25,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-bad-fee',
        ]));
        $this->assertSame(400, $badFee->getStatusCode());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-crud',
        ]));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/invoice-financing', ['limit' => '10'], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/invoice-financing/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/invoice-financing/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/invoice-financing/' . $id, $this->validPayload([
            'expected_version' => 1,
            'advance_rate_bps' => 9000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(90000, $updated['data']['result']['advance_cents']);
        $this->assertSame(87500, $updated['data']['result']['net_instant_payout_cents']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/invoice-financing/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/invoice-financing/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());

        $afterDelUpdate = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/invoice-financing/' . $id, $this->validPayload([
            'expected_version' => 2,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDelUpdate->getStatusCode());
    }

    public function test_degraded_fallback_queues_manual_underwriting_and_auth_fails_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/invoice-financing', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f63-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_manual_underwriting', $body['data']['status']);
        $this->assertFalse($body['data']['result']['approved']);
        $this->assertTrue($body['data']['result']['partner_underwritten']);
        $this->assertSame(0, $body['data']['result']['platform_default_liability_cents']);
        $this->assertSame(0, $body['data']['result']['net_instant_payout_cents']);
        $this->assertNull($body['data']['result']['payout_sla_hours']);
    }
}
