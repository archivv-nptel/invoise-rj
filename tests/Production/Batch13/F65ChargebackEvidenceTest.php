<?php

declare(strict_types=1);

namespace Tests\Production\Batch13;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Controllers\F65ChargebackEvidenceController;
use App\Production\Batch13\Repositories\F65ChargebackEvidenceRepository;
use App\Production\Batch13\Services\F65ChargebackEvidenceService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F65ChargebackEvidenceTest extends TestCase
{
    private Capsule $capsule;
    private F65ChargebackEvidenceController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f65_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f65_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f65_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch13-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('c', 32)));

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
            'id' => 'key_f65_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f65_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f65_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F65ChargebackEvidenceService(new F65ChargebackEvidenceRepository(), $this->resilience);
        $this->controller = new F65ChargebackEvidenceController(new InvoiseAuthGuard(), $service);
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
            'dispute_id' => 'dp_chb_001',
            'invoice_id' => 'inv_2026_0099',
            'currency' => 'USD',
            'disputed_amount_cents' => 14900,
            'reason_code' => 'fraudulent',
            'hours_until_deadline' => 72,
            'customer_email' => 'alice.jones@acme.example',
            'customer_ip' => '203.0.113.42',
            'usage_events_count' => 7,
            'invoice_pdf_sha256' => hash('sha256', 'invoice-pdf-bytes-0099'),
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

    public function test_execute_masks_pii_scores_evidence_and_replays_idempotently(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f65-001',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/chargeback-evidence', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);
        $this->assertFalse($body1['replayed']);
        $this->assertSame('evidence_kit_ready', $body1['data']['status']);
        $this->assertFalse($body1['data']['result']['auto_submit_48h_triggered']);
        $this->assertSame('a***@acme.example', $body1['data']['result']['masked_email']);
        $this->assertSame('203.0.113.0/24', $body1['data']['result']['masked_ip']);
        // 40 base + min(40, 7 * 4 = 28) + 20 IP/login = 88
        $this->assertSame(88, $body1['data']['result']['evidence_strength_score']);
        $this->assertSame(64, strlen((string) $body1['data']['result']['rebuttal_kit_sha256']));

        $resultJson = (string) json_encode($body1['data']['result']);
        $this->assertStringNotContainsString('alice.jones@acme.example', $resultJson);
        $this->assertStringNotContainsString('203.0.113.42', $resultJson);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/chargeback-evidence', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);
        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_auto_submit_48h_guard_triggers_and_caps_usage_score_at_100(): void
    {
        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload([
                'hours_until_deadline' => 48,
                'usage_events_count' => 25,
                'reason_code' => 'product_not_received',
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-48h',
            ],
        ));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertSame('auto_submitted_48h_guard', $body['data']['status']);
        $this->assertTrue($body['data']['result']['auto_submit_48h_triggered']);
        // 40 + min(40, 100) + 20 = 100
        $this->assertSame(100, $body['data']['result']['evidence_strength_score']);
    }

    public function test_rejects_invalid_invoice_pdf_sha256_and_deadline_with_400(): void
    {
        $badSha = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(['invoice_pdf_sha256' => 'not-a-valid-sha256']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-bad-sha',
            ],
        ));
        $this->assertSame(400, $badSha->getStatusCode());
        $this->assertStringContainsString('INVALID_INVOICE_PDF_SHA256', (string) $badSha->getContent());

        $badDeadline = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(['hours_until_deadline' => 0]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-bad-deadline',
            ],
        ));
        $this->assertSame(400, $badDeadline->getStatusCode());
        $this->assertStringContainsString('INVALID_DEADLINE_HOURS', (string) $badDeadline->getContent());
    }

    public function test_rejects_invalid_reason_code_and_ip_with_400(): void
    {
        $badReason = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(['reason_code' => 'buyers_remorse']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-bad-reason',
            ],
        ));
        $this->assertSame(400, $badReason->getStatusCode());
        $this->assertStringContainsString('INVALID_REASON_CODE', (string) $badReason->getContent());

        $badIp = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(['customer_ip' => 'not-an-ipv4']),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-bad-ip',
            ],
        ));
        $this->assertSame(400, $badIp->getStatusCode());
        $this->assertStringContainsString('INVALID_CUSTOMER_IP', (string) $badIp->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-crud',
            ],
        ));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/chargeback-evidence?limit=10',
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ));
        $this->assertSame(200, $listRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));

        $idorRes = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/chargeback-evidence/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenB],
        ), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/chargeback-evidence/' . $id,
            $this->validPayload(['expected_version' => 9]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/chargeback-evidence/' . $id,
            $this->validPayload([
                'expected_version' => 1,
                'hours_until_deadline' => 24,
                'usage_events_count' => 10,
            ]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame('auto_submitted_48h_guard', $updated['data']['status']);
        $this->assertSame(100, $updated['data']['result']['evidence_strength_score']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest(
            'DELETE',
            '/api/v2/invoise_rj/chargeback-evidence/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delBody */
        $delBody = json_decode((string) $delRes->getContent(), true);
        $this->assertFalse($delBody['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest(
            'GET',
            '/api/v2/invoise_rj/chargeback-evidence/' . $id,
            [],
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_and_auth_guard_fail_closed(): void
    {
        $unauth = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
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
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(),
            ['Authorization' => 'Bearer ' . $this->viewerToken],
        ));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/chargeback-evidence',
            $this->validPayload(['hours_until_deadline' => 12]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f65-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_draft_kit_only', $body['data']['status']);
        $this->assertFalse($body['data']['result']['auto_submit_48h_triggered']);
        $this->assertSame('a***@acme.example', $body['data']['result']['masked_email']);
        $this->assertSame('203.0.113.0/24', $body['data']['result']['masked_ip']);
    }
}
