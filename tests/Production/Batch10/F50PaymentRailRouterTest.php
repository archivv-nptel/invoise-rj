<?php

declare(strict_types=1);

namespace Tests\Production\Batch10;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Controllers\F50PaymentRailRouterController;
use App\Production\Batch10\Repositories\F50PaymentRailRouterRepository;
use App\Production\Batch10\Services\F50PaymentRailRouterService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F50PaymentRailRouterTest extends TestCase
{
    private Capsule $capsule;
    private F50PaymentRailRouterController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f50_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f50_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f50_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch10-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('m', 32)));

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
        $batch10Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001001_create_prod_batch10_tables.php';
        $batch10Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f50_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f50_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f50_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F50PaymentRailRouterService(new F50PaymentRailRouterRepository(), $this->resilience);
        $this->controller = new F50PaymentRailRouterController(new InvoiseAuthGuard(), $service);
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
            'invoice_id' => 'inv_2026_00050',
            'currency' => 'USD',
            'amount_cents' => 250000,
            'payment_method_token' => 'tok_pm_ach_verified_001',
            'steer_threshold_cents' => 200000,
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

    public function test_auto_steers_usd_above_threshold_to_ach_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-usd-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('routed', $body1['data']['status']);
        $this->assertSame('ach', $body1['data']['result']['selected_rail']);
        $this->assertTrue($body1['data']['result']['steered']);
        $this->assertFalse($body1['data']['result']['buyer_override_applied']);
        // USD 2500.00 (250000 cents): card fee = 250000*290/10000 + 30 = 7280; ACH capped = 500; savings = 6780
        $this->assertSame(7280, $body1['data']['result']['card_fee_cents']);
        $this->assertSame(500, $body1['data']['result']['selected_rail_fee_cents']);
        $this->assertSame(6780, $body1['data']['result']['fee_savings_cents']);
        $this->assertEquals(round((6780 / 7280) * 100, 2), $body1['data']['result']['savings_pct']);
        $this->assertSame(F50PaymentRailRouterService::EVENT_TYPE, $body1['event']['type']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_auto_steers_inr_to_upi_with_zero_fee_and_respects_buyer_override(): void
    {
        $upiRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload([
            'currency' => 'INR',
            'amount_cents' => 300000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-inr-upi',
        ]));
        $this->assertSame(201, $upiRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $upiRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $upiBody */
        $upiBody = json_decode((string) $upiRes->getContent(), true);
        $this->assertSame('upi', $upiBody['data']['result']['selected_rail']);
        $this->assertSame(0, $upiBody['data']['result']['selected_rail_fee_cents']);
        $this->assertSame(8730, $upiBody['data']['result']['card_fee_cents']);
        $this->assertSame(8730, $upiBody['data']['result']['fee_savings_cents']);
        $this->assertEquals(100.0, $upiBody['data']['result']['savings_pct']);

        $overrideRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload([
            'currency' => 'INR',
            'amount_cents' => 300000,
            'buyer_override_rail' => 'card',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-inr-override',
        ]));
        $this->assertSame(201, $overrideRes->getStatusCode());
        /** @var array<string, mixed> $overrideBody */
        $overrideBody = json_decode((string) $overrideRes->getContent(), true);
        $this->assertSame('card', $overrideBody['data']['result']['selected_rail']);
        $this->assertTrue($overrideBody['data']['result']['buyer_override_applied']);
        $this->assertFalse($overrideBody['data']['result']['steered']);
        $this->assertSame(0, $overrideBody['data']['result']['fee_savings_cents']);
        $this->assertEquals(0.0, $overrideBody['data']['result']['savings_pct']);
    }

    public function test_below_threshold_stays_on_card_and_validates_eur_gbp_steering(): void
    {
        $belowRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload([
            'amount_cents' => 50000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-below',
        ]));
        $this->assertSame(201, $belowRes->getStatusCode());
        /** @var array<string, mixed> $belowBody */
        $belowBody = json_decode((string) $belowRes->getContent(), true);
        $this->assertSame('card', $belowBody['data']['result']['selected_rail']);
        $this->assertFalse($belowBody['data']['result']['steered']);
        $this->assertSame(0, $belowBody['data']['result']['fee_savings_cents']);

        $eurRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload([
            'currency' => 'EUR',
            'amount_cents' => 200000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-eur',
        ]));
        /** @var array<string, mixed> $eurBody */
        $eurBody = json_decode((string) $eurRes->getContent(), true);
        $this->assertSame('sepa', $eurBody['data']['result']['selected_rail']);
        $this->assertSame(35, $eurBody['data']['result']['selected_rail_fee_cents']);

        $gbpRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload([
            'currency' => 'GBP',
            'amount_cents' => 200000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-gbp',
        ]));
        /** @var array<string, mixed> $gbpBody */
        $gbpBody = json_decode((string) $gbpRes->getContent(), true);
        $this->assertSame('faster_payments', $gbpBody['data']['result']['selected_rail']);
        $this->assertSame(25, $gbpBody['data']['result']['selected_rail_fee_cents']);
    }

    public function test_rejects_raw_pci_card_fields_with_400(): void
    {
        $forbiddenPayloads = [
            ['card_number' => '4111111111111111'],
            ['pan' => '4111111111111111'],
            ['cvv' => '123'],
            ['cvc' => '999'],
            ['payment_details' => ['card_number' => '4111111111111111']],
        ];

        foreach ($forbiddenPayloads as $idx => $extra) {
            $res = $this->controller->execute($this->makeRequest(
                'POST',
                '/api/v2/invoise_rj/payment-rail-router',
                $this->validPayload($extra),
                [
                    'Authorization' => 'Bearer ' . $this->tokenA,
                    'Idempotency-Key' => 'idem-f50-pci-' . $idx,
                ],
            ));
            $this->assertSame(400, $res->getStatusCode());
            $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
            /** @var array<string, mixed> $body */
            $body = json_decode((string) $res->getContent(), true);
            $this->assertSame('PCI_RAW_CARD_DATA_FORBIDDEN', $body['error']['code']);
        }
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/payment-rail-router?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/payment-rail-router/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/payment-rail-router/' . $id, $this->validPayload([
            'expected_version' => 7,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/payment-rail-router/' . $id, $this->validPayload([
            'expected_version' => 1,
            'buyer_override_rail' => 'card',
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame('card', $updated['data']['result']['selected_rail']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/payment-rail-router/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/payment-rail-router/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/payment-rail-router', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f50-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_default_rail', $body['data']['status']);
        $this->assertSame('card', $body['data']['result']['selected_rail']);
        $this->assertFalse($body['data']['result']['steered']);
        $this->assertSame(0, $body['data']['result']['fee_savings_cents']);
    }
}
