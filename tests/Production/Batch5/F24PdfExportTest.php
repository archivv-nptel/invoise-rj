<?php

declare(strict_types=1);

namespace Tests\Production\Batch5;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Controllers\F24PdfExportController;
use App\Production\Batch5\Repositories\F24PdfExportRepository;
use App\Production\Batch5\Services\F24PdfExportService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F24PdfExportTest extends TestCase
{
    private Capsule $capsule;
    private F24PdfExportController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f24_alpha_secret_0001';
    private string $betaKey = 'inv_test_f24_beta_secret_0002';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch5-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('e', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();
        $schema->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64)->index();
            $table->string('actor_id', 64);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });
        $schema->create('invoise_rj_document_export_jobs_f24', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('rendered');
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('deleted_at')->nullable();
            $table->timestamps();
            $table->unique(['tenant_id', 'idempotency_key']);
        });
        $schema->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F24PdfExportService(new F24PdfExportRepository(), $this->resilience);
        $this->controller = new F24PdfExportController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f24-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/r01-deterministic-pdf-branded-report-export', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);

        return $req;
    }

    /**
     * @return array<string, mixed>
     */
    private function validPayload(): array
    {
        return [
            'contract_version' => 'contracts.pdf.render.http.v1',
            'template_id' => 'invoice-branded-v1',
            'pdf_profile' => 'PDF/A-1b',
            'brand_color' => '#1e40af',
            'title' => 'Q4 & FY26 Executive Invoice Summary',
            'sections' => [
                [
                    'heading' => 'Revenue & Taxes',
                    'body' => 'Total invoiced: $125,000 <verified> for "Meridian Corp".',
                ],
                [
                    'heading' => 'Compliance Notes',
                    'body' => 'Archived under PDF/A-1b deterministic rendering profile.',
                ],
            ],
        ];
    }

    public function testDeterministicDigestHtmlEscapingSlaAndIdempotentReplay(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-det-1'));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        $digest1 = (string) $json1['data']['result']['pdf_artifact_sha256'];
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $digest1);
        self::assertTrue($json1['data']['result']['sla']['meets_sla']);
        self::assertSame(900, $json1['data']['result']['sla']['p95_target_ms']);
        self::assertSame('#1E40AF', $json1['data']['result']['ast']['brand_color']);
        self::assertStringContainsString('Q4 &amp; FY26 Executive Invoice Summary', (string) $json1['data']['result']['sanitized_html']);
        self::assertStringContainsString('&lt;verified&gt;', (string) $json1['data']['result']['sanitized_html']);
        self::assertSame('com.meridian.r20.r01_deterministic_pdf_branded_report_export.v1', $json1['event']['type']);
        self::assertSame('/api/v2/invoise_rj/r01-deterministic-pdf-branded-report-export', $json1['event']['source']);

        // Identical input with a distinct Idempotency-Key must produce the exact same SHA-256 artifact digest
        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-det-2'));
        self::assertSame(201, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertSame($digest1, $json2['data']['result']['pdf_artifact_sha256']);

        // Idempotent replay with first key returns 200 and replayed=true
        $replay = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-det-1'));
        self::assertSame(200, $replay->getStatusCode());
        $replayJson = json_decode((string) $replay->getContent(), true);
        self::assertTrue($replayJson['replayed']);
        self::assertSame($json1['data']['id'], $replayJson['data']['id']);

        // List endpoint returns both records for tenant_alpha
        $listRes = $this->controller->index($this->makeRequest('GET', [], $this->alphaKey));
        self::assertSame(200, $listRes->getStatusCode());
        $listJson = json_decode((string) $listRes->getContent(), true);
        self::assertSame(2, $listJson['count']);
    }

    public function testUnsafeXssPayloadsRejectedWith422(): void
    {
        $vectors = [
            ['title' => 'Report <script>alert(1)</script>'],
            ['title' => 'javascript:alert(document.cookie)'],
            ['sections' => [['heading' => '<iframe src="https://evil.test"></iframe>', 'body' => 'Safe body']]],
            ['sections' => [['heading' => 'Safe Heading', 'body' => '<img src=x onerror=alert(1)>']]],
            ['sections' => [['heading' => 'Safe Heading', 'body' => '<svg onload=steal()>']]],
        ];

        foreach ($vectors as $idx => $override) {
            $payload = array_merge($this->validPayload(), $override);
            $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-xss-' . $idx));
            self::assertSame(422, $res->getStatusCode());
            $json = json_decode((string) $res->getContent(), true);
            self::assertSame('UNSAFE_TEMPLATE_CONTENT', $json['error']['code']);
        }
    }

    public function testInvalidBrandColorAndPdfProfileRejectedWith422(): void
    {
        $invalidColors = ['red', '#123', '#GGGGGG', '1E40AF', '#1E40AF00'];
        foreach ($invalidColors as $idx => $badColor) {
            $payload = $this->validPayload();
            $payload['brand_color'] = $badColor;
            $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-color-' . $idx));
            self::assertSame(422, $res->getStatusCode());
            $json = json_decode((string) $res->getContent(), true);
            self::assertSame('INVALID_BRAND_COLOR', $json['error']['code']);
        }

        $badProfilePayload = $this->validPayload();
        $badProfilePayload['pdf_profile'] = 'PDF/X-4';
        $profileRes = $this->controller->execute($this->makeRequest('POST', $badProfilePayload, $this->alphaKey, 'idem-profile-bad'));
        self::assertSame(422, $profileRes->getStatusCode());
        $profileJson = json_decode((string) $profileRes->getContent(), true);
        self::assertSame('INVALID_PDF_PROFILE', $profileJson['error']['code']);
    }

    public function testFailClosedAuthSpoofedHeaderAndCrossTenantIdorProtection(): void
    {
        self::assertSame(
            401,
            $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null, 'idem-unauth'))->getStatusCode(),
        );

        $created = json_decode(
            (string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(),
            true,
        );
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        // Cross-tenant read, update, and delete must all fail closed with 404
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
        self::assertSame(
            404,
            $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'title' => 'Hijack'], $this->betaKey), $id)->getStatusCode(),
        );
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testOptimisticLockConflictSoftDeleteNoQuotaRefundAndNoResurrection(): void
    {
        $created = json_decode(
            (string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-crud'))->getContent(),
            true,
        );
        $id = (string) $created['data']['id'];
        $originalDigest = (string) $created['data']['result']['pdf_artifact_sha256'];

        // Update with matching expected_version succeeds and bumps version to 2
        $upd = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'title' => 'Revised FY26 Executive Summary'], $this->alphaKey),
            $id,
        );
        self::assertSame(200, $upd->getStatusCode());
        $updJson = json_decode((string) $upd->getContent(), true);
        self::assertSame(2, $updJson['data']['version']);
        self::assertNotSame($originalDigest, $updJson['data']['result']['pdf_artifact_sha256']);

        // Stale expected_version returns 409 VERSION_CONFLICT
        $conflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'title' => 'Stale Update'], $this->alphaKey),
            $id,
        );
        self::assertSame(409, $conflict->getStatusCode());
        $conflictJson = json_decode((string) $conflict->getContent(), true);
        self::assertSame('VERSION_CONFLICT', $conflictJson['error']['code']);

        // Soft-delete preserves immutable quota (2 sections = 2 quota units, never refunded)
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(2, $delJson['data']['immutable_quota_consumed']);

        // Deleted record cannot be fetched or resurrected via update
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(
            404,
            $this->controller->update($this->makeRequest('PUT', ['expected_version' => 2, 'title' => 'Resurrect'], $this->alphaKey), $id)->getStatusCode(),
        );
    }

    public function testDegradedTenantTriggersDeterministicHtmlPrintFallback(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-degraded'));
        self::assertSame(201, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);

        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('html_print_fallback', $json['data']['status']);
        self::assertTrue($json['data']['result']['degraded_fallback_used']);
        self::assertSame('html_print_fallback', $json['data']['result']['fallback_mode']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $json['data']['result']['pdf_artifact_sha256']);
        self::assertSame('html_print_fallback', $json['event']['data']['fallback_mode']);
    }
}
