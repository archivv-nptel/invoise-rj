<?php

declare(strict_types=1);

namespace Tests\Production\Batch11;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Controllers\F55GlobalTaxIdController;
use App\Production\Batch11\Repositories\F55GlobalTaxIdRepository;
use App\Production\Batch11\Services\F55GlobalTaxIdService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F55GlobalTaxIdTest extends TestCase
{
    private Capsule $capsule;
    private F55GlobalTaxIdController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f55_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f55_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f55_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch11-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('o', 32)));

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
            'id' => 'key_f55_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f55_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f55_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F55GlobalTaxIdService(new F55GlobalTaxIdRepository(), $this->resilience);
        $this->controller = new F55GlobalTaxIdController(new InvoiseAuthGuard(), $service);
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
            'regime' => 'EU_VIES',
            'tax_id' => 'DE123456789',
            'seller_country' => 'FR',
            'buyer_country' => 'DE',
            'invoice_subtotal_cents' => 100000,
            'domestic_tax_rate_bps' => 2000,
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

    public function test_eu_vies_cross_border_reverse_charge_and_idempotent_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f55-eu-001',
        ];

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('validated', $body1['data']['status']);
        $this->assertTrue($body1['data']['result']['reverse_charge_applied']);
        $this->assertSame(0, $body1['data']['result']['effective_tax_rate_bps']);
        $this->assertSame(0, $body1['data']['result']['tax_amount_cents']);
        $this->assertSame(100000, $body1['data']['result']['total_amount_cents']);
        $this->assertSame(
            'Reverse charge: Customer to account for VAT/GST under Article 196 / cross-border B2B rules.',
            $body1['data']['result']['reverse_charge_notice'],
        );
        $this->assertSame(64, strlen((string) $body1['data']['result']['validation_proof_sha256']));

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_valid_au_abn_checksum_and_domestic_tax_calculation(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload([
            'regime' => 'AU_ABN',
            'tax_id' => '51824753556',
            'seller_country' => 'AU',
            'buyer_country' => 'AU',
            'invoice_subtotal_cents' => 25555,
            'domestic_tax_rate_bps' => 1000,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f55-abn-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['data']['result']['reverse_charge_applied']);
        $this->assertSame(1000, $body['data']['result']['effective_tax_rate_bps']);
        // intdiv(25555 * 1000 + 5000, 10000) = 2556
        $this->assertSame(2556, $body['data']['result']['tax_amount_cents']);
        $this->assertSame(28111, $body['data']['result']['total_amount_cents']);
        $this->assertNull($body['data']['result']['reverse_charge_notice']);
    }

    public function test_valid_in_gstin_domestic_calculation(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload([
            'regime' => 'IN_GSTIN',
            'tax_id' => '27AAACM1234F1Z5',
            'seller_country' => 'IN',
            'buyer_country' => 'IN',
            'invoice_subtotal_cents' => 100000,
            'domestic_tax_rate_bps' => 1800,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f55-gstin-001',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('IN_GSTIN', $body['data']['result']['regime']);
        $this->assertFalse($body['data']['result']['reverse_charge_applied']);
        $this->assertSame(18000, $body['data']['result']['tax_amount_cents']);
        $this->assertSame(118000, $body['data']['result']['total_amount_cents']);
    }

    public function test_rejects_invalid_tax_id_formats_and_abn_checksum_with_400(): void
    {
        $invalidCases = [
            ['regime' => 'AU_ABN', 'tax_id' => '51824753557', 'key' => 'idem-f55-bad-abn-ck'],
            ['regime' => 'AU_ABN', 'tax_id' => '5182475355', 'key' => 'idem-f55-bad-abn-len'],
            ['regime' => 'IN_GSTIN', 'tax_id' => '27AAACM1234F0Z5', 'key' => 'idem-f55-bad-gstin'],
            ['regime' => 'EU_VIES', 'tax_id' => '12INVALID', 'key' => 'idem-f55-bad-vies'],
        ];

        foreach ($invalidCases as $case) {
            $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload([
                'regime' => $case['regime'],
                'tax_id' => $case['tax_id'],
            ]), [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => $case['key'],
            ]));

            $this->assertSame(400, $res->getStatusCode(), "Expected 400 for {$case['regime']} {$case['tax_id']}");
            $this->assertStringContainsString('INVALID_TAX_ID_FORMAT', (string) $res->getContent());
            $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        }
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f55-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/global-tax-id/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/global-tax-id/' . $id, $this->validPayload([
            'expected_version' => 9,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/global-tax-id/' . $id, $this->validPayload([
            'expected_version' => 1,
            'seller_country' => 'DE',
            'buyer_country' => 'DE',
            'domestic_tax_rate_bps' => 1900,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertFalse($updated['data']['result']['reverse_charge_applied']);
        $this->assertSame(19000, $updated['data']['result']['tax_amount_cents']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/global-tax-id/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/global-tax-id/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_gov_api_enables_grace_period_and_async_retry(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f55-degraded',
        ]));

        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('degraded_grace_async_retry', $body['data']['status']);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
        $this->assertTrue($body['data']['result']['grace_period_enabled']);
        $this->assertTrue($body['data']['result']['async_retry_scheduled']);
    }

    public function test_auth_guard_fail_closed_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/global-tax-id', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $indexRes = $this->controller->index($this->makeRequest('GET', '/api/v2/invoise_rj/global-tax-id?limit=10', [], [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(200, $indexRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $indexRes->headers->get('Cache-Control'));
    }
}
