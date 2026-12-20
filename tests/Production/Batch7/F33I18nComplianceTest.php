<?php

declare(strict_types=1);

namespace Tests\Production\Batch7;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Controllers\F33I18nComplianceController;
use App\Production\Batch7\Repositories\F33I18nComplianceRepository;
use App\Production\Batch7\Services\F33I18nComplianceService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F33I18nComplianceTest extends TestCase
{
    private Capsule $capsule;
    private F33I18nComplianceController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f33_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f33_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f33_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch7-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('k', 32)));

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
            'id' => 'key_f33_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f33_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f33_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F33I18nComplianceService(new F33I18nComplianceRepository(), $this->resilience);
        $this->controller = new F33I18nComplianceController(new InvoiseAuthGuard(), $service);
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
            'locale' => 'ar-SA',
            'compliance_pack' => 'sa_zatca',
            'messages' => [
                'invoice.title' => 'فاتورة ضريبية {invoiceNumber}',
                'invoice.items' => '{count, plural, one {# بند} other {# بنود}}',
                'invoice.total' => 'الإجمالي المستحق: {amount}',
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

    public function test_execute_rtl_ar_sa_zatca_extracts_icu_and_meets_gzip_sla(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-rtl-001',
        ];
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload(), $headers));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('compiled', $body['data']['status']);
        $this->assertSame('ar-SA', $body['data']['result']['effective_locale']);
        $this->assertSame('rtl', $body['data']['result']['direction']);
        $this->assertSame('sa_zatca', $body['data']['result']['compliance_pack']);
        $this->assertSame(['invoiceNumber'], $body['data']['result']['placeholders_by_key']['invoice.title']);
        $this->assertSame(['count'], $body['data']['result']['placeholders_by_key']['invoice.items']);
        $this->assertSame(['amount'], $body['data']['result']['placeholders_by_key']['invoice.total']);
        $this->assertSame(3, $body['data']['result']['placeholder_count']);
        $this->assertLessThan(15360, $body['data']['result']['gzipped_bytes']);
        $this->assertTrue($body['data']['result']['sla_met']);
        $this->assertSame(64, strlen((string) $body['data']['result']['bundle_sha256']));
        $this->assertSame(F33I18nComplianceService::EVENT_TYPE, $body['event']['type']);
    }

    public function test_execute_ltr_locale_and_idempotent_replay(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-ltr-001',
        ];
        $payload = $this->validPayload([
            'locale' => 'hi-IN',
            'compliance_pack' => 'in_gst',
            'messages' => [
                'invoice.title' => 'GST चालान {invoiceNumber}',
                'invoice.tax' => 'कुल कर: {taxAmount}',
            ],
        ]);

        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $payload, $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertSame('ltr', $body1['data']['result']['direction']);
        $this->assertSame('in_gst', $body1['data']['result']['compliance_pack']);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $payload, $headers));
        $this->assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_unbalanced_icu_braces_and_xss_payloads(): void
    {
        $unbalanced = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload([
            'messages' => [
                'invoice.broken' => 'Total due: {amount',
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-unbalanced',
        ]));
        $this->assertSame(400, $unbalanced->getStatusCode());
        /** @var array<string, mixed> $unbalancedBody */
        $unbalancedBody = json_decode((string) $unbalanced->getContent(), true);
        $this->assertSame('INVALID_ICU_OR_XSS', $unbalancedBody['error']['code']);

        $extraClose = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload([
            'messages' => [
                'invoice.extra' => 'Total due: {amount}}',
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-extra-close',
        ]));
        $this->assertSame(400, $extraClose->getStatusCode());

        $xssScript = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload([
            'messages' => [
                'invoice.xss' => '<script>alert(1)</script> Invoice',
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-xss-script',
        ]));
        $this->assertSame(400, $xssScript->getStatusCode());

        $xssJs = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload([
            'messages' => [
                'invoice.js' => 'Click javascript:void(0) to pay',
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-xss-js',
        ]));
        $this->assertSame(400, $xssJs->getStatusCode());

        $xssHandler = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload([
            'messages' => [
                'invoice.handler' => '<img src=x onerror=alert(1)>',
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-xss-handler',
        ]));
        $this->assertSame(400, $xssHandler->getStatusCode());
    }

    public function test_optimistic_locking_conflict_and_cross_tenant_idor(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-crud',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/i18n-compliance/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/i18n-compliance/' . $id, $this->validPayload([
            'expected_version' => 99,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/i18n-compliance/' . $id, $this->validPayload([
            'expected_version' => 1,
            'locale' => 'de-DE',
            'compliance_pack' => 'eu_vat',
            'messages' => [
                'invoice.title' => 'Rechnung {invoiceNumber}',
            ],
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame('ltr', $updated['data']['result']['direction']);
    }

    public function test_delete_preserves_quota_ledger_and_prevents_resurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-del',
        ]));
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $this->assertGreaterThan(0, $ledgerBefore);

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/i18n-compliance/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertTrue($delBody['data']['deleted']);
        $this->assertFalse($delBody['data']['quota_refunded']);

        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/i18n-compliance/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());

        $resurrect = $this->controller->update($this->makeRequest('PUT', '/api/v2/invoise_rj/i18n-compliance/' . $id, $this->validPayload([
            'expected_version' => 1,
        ]), [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $resurrect->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/i18n-compliance', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f33-degraded',
        ]));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_default_locale', $body['data']['status']);
        $this->assertSame('en-US', $body['data']['result']['effective_locale']);
        $this->assertSame('ltr', $body['data']['result']['direction']);
        $this->assertTrue($body['data']['result']['degraded_fallback_used']);
    }
}
