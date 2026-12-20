<?php

declare(strict_types=1);

namespace Tests\Production\Batch4;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Controllers\F19OnboardingImporterController;
use App\Production\Batch4\Repositories\F19OnboardingImporterRepository;
use App\Production\Batch4\Services\F19OnboardingImporterService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F19OnboardingImporterTest extends TestCase
{
    private Capsule $capsule;
    private F19OnboardingImporterController $controller;
    private F19OnboardingImporterRepository $repository;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f19_alpha_secret_0001';
    private string $betaKey = 'inv_test_f19_beta_secret_0002';
    private string $viewerKey = 'inv_test_f19_viewer_secret_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch4-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('k', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();
        $schema->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $schema->create('invoise_rj_onboarding_progress_f19', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48);
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('created_at')->useCurrent();
            $table->timestamp('updated_at')->useCurrent();
            $table->timestamp('deleted_at')->nullable();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $schema->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 32);
            $table->string('record_id', 64);
            $table->integer('units_consumed');
            $table->string('audit_checksum', 128);
            $table->timestamp('recorded_at')->useCurrent();
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Developer Key',
            'token_hash' => hash('sha256', $this->alphaKey),
            'roles_json' => ['developer', 'billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Developer Key',
            'token_hash' => hash('sha256', $this->betaKey),
            'roles_json' => ['developer', 'billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_viewer',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_viewer',
            'key_name' => 'Alpha Read-Only Key',
            'token_hash' => hash('sha256', $this->viewerKey),
            'roles_json' => ['viewer'],
            'is_revoked' => false,
        ]);

        $this->repository = new F19OnboardingImporterRepository();
        $this->resilience = new TenantResilienceGuard();
        $service = new F19OnboardingImporterService($this->repository, $this->resilience);
        $this->controller = new F19OnboardingImporterController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(
        string $method,
        array $body,
        ?string $apiKey,
        string $idemKey = 'idem-f19-1',
        ?string $tenantHeader = null,
    ): Request {
        $req = Request::create('/api/v2/invoise_rj/onboarding-importer', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);
        if ($tenantHeader !== null) {
            $req->headers->set('X-Tenant-Id', $tenantHeader);
        }

        return $req;
    }

    /**
     * @return array<string, mixed>
     */
    private function validPayload(): array
    {
        return [
            'contract_version' => 'internal.core.v1',
            'current_step' => 'connect_source',
            'source_type' => 'csv_upload',
            'template_id' => 'saas_b2b_invoice_v1',
            'lcp_ms' => 420,
            'field_mappings' => [
                'invoice_number' => 'inv_no',
                'customer_name' => 'client',
                'currency' => 'curr',
                'amount_cents' => 'total_cents',
            ],
            'rows' => [
                ['inv_no' => 'INV-1001', 'client' => 'Acme Corp', 'curr' => 'USD', 'total_cents' => 25000],
                ['inv_no' => 'INV-1002', 'client' => 'Globex LLC', 'curr' => 'eur', 'total_cents' => 14900],
            ],
        ];
    }

    public function testExecuteCreatesOnboardingRecordAndReplaysIdempotently(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        self::assertSame('tenant_alpha', $json1['data']['tenant_id']);
        self::assertSame('connect_source', $json1['data']['status']);
        self::assertSame('saas_b2b_invoice_v1', $json1['data']['result']['template_instance']['template_id']);
        self::assertSame(2, $json1['data']['result']['import_summary']['valid_rows']);
        self::assertSame(0, $json1['data']['result']['import_summary']['invalid_rows']);
        self::assertSame(420, $json1['data']['result']['sla']['lcp_ms']);
        self::assertTrue($json1['data']['result']['sla']['within_sla']);
        self::assertFalse($json1['data']['degraded_fallback_used']);
        self::assertSame('com.meridian.r20.zero_friction_importer_interactive_templates.v1', $json1['event']['type']);
        self::assertSame('/api/v2/invoise_rj/zero-friction-importer-interactive-templates', $json1['event']['source']);
        self::assertFalse($json1['replayed']);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
    }

    public function testProgressiveDisclosureStateMachineAllowsSequentialStepsAndRejectsIllegalJumps(): void
    {
        $illegalInit = $this->validPayload();
        $illegalInit['current_step'] = 'completed';
        $badInitRes = $this->controller->execute($this->makeRequest('POST', $illegalInit, $this->alphaKey, 'idem-bad-init'));
        self::assertSame(422, $badInitRes->getStatusCode());
        $badInitJson = json_decode((string) $badInitRes->getContent(), true);
        self::assertSame('INVALID_STEP_TRANSITION', $badInitJson['error']['code']);

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-seq'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $jumpRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'current_step' => 'preview_template'], $this->alphaKey),
            $id,
        );
        self::assertSame(422, $jumpRes->getStatusCode());
        $jumpJson = json_decode((string) $jumpRes->getContent(), true);
        self::assertSame('INVALID_STEP_TRANSITION', $jumpJson['error']['code']);

        $steps = ['map_fields', 'validate_rows', 'preview_template', 'completed'];
        $version = 1;
        foreach ($steps as $nextStep) {
            $upd = $this->controller->update(
                $this->makeRequest('PUT', ['expected_version' => $version, 'current_step' => $nextStep], $this->alphaKey),
                $id,
            );
            self::assertSame(200, $upd->getStatusCode());
            $updJson = json_decode((string) $upd->getContent(), true);
            self::assertSame($nextStep, $updJson['data']['status']);
            self::assertSame($version + 1, $updJson['data']['version']);
            $version++;
        }

        $backwardRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => $version, 'current_step' => 'connect_source'], $this->alphaKey),
            $id,
        );
        self::assertSame(422, $backwardRes->getStatusCode());
        $backwardJson = json_decode((string) $backwardRes->getContent(), true);
        self::assertSame('INVALID_STEP_TRANSITION', $backwardJson['error']['code']);
    }

    public function testFieldMappingAndRowValidationRejectsBadCurrencyAndNegativeAmountsWithoutCrashing(): void
    {
        $payload = $this->validPayload();
        $payload['rows'] = [
            ['inv_no' => 'INV-2001', 'client' => 'Valid Co', 'curr' => 'GBP', 'total_cents' => 9900],
            ['inv_no' => 'INV-2002', 'client' => 'Bad Currency Co', 'curr' => 'ZZZ', 'total_cents' => 5000],
            ['inv_no' => 'INV-2003', 'client' => 'Negative Co', 'curr' => 'USD', 'total_cents' => -150],
            ['inv_no' => 'INV-2004', 'client' => 'Float Co', 'curr' => 'USD', 'total_cents' => 19.99],
            'corrupted-non-array-row',
        ];

        $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-rows'));
        self::assertSame(201, $res->getStatusCode());

        $json = json_decode((string) $res->getContent(), true);
        $summary = $json['data']['result']['import_summary'];
        self::assertSame(5, $summary['total_rows']);
        self::assertSame(1, $summary['valid_rows']);
        self::assertSame(4, $summary['invalid_rows']);
        self::assertCount(1, $summary['mapped_rows']);
        self::assertSame('GBP', $summary['mapped_rows'][0]['currency']);
        self::assertSame(9900, $summary['mapped_rows'][0]['amount_cents']);
        self::assertCount(4, $summary['error_report']);
        self::assertStringContainsString('INVALID_CURRENCY_CODE', $summary['error_report'][0]['errors'][0]);
        self::assertStringContainsString('NEGATIVE_AMOUNT_CENTS', $summary['error_report'][1]['errors'][0]);
        self::assertStringContainsString('INVALID_AMOUNT_CENTS', $summary['error_report'][2]['errors'][0]);
        self::assertStringContainsString('MALFORMED_ROW_OBJECT', $summary['error_report'][3]['errors'][0]);
    }

    public function testTemplateCatalogInstantiationAndLcpSlaTracking(): void
    {
        foreach (['saas_b2b_invoice_v1', 'agency_retainer_v1', 'ecommerce_receipt_v1'] as $idx => $templateId) {
            $payload = $this->validPayload();
            $payload['template_id'] = $templateId;
            $payload['lcp_ms'] = $idx === 2 ? 1450 : 850;

            $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-tpl-' . $idx));
            self::assertSame(201, $res->getStatusCode());
            $json = json_decode((string) $res->getContent(), true);
            self::assertSame($templateId, $json['data']['result']['template_instance']['template_id']);
            self::assertSame($idx !== 2, $json['data']['result']['sla']['within_sla']);
        }

        $badTemplate = $this->validPayload();
        $badTemplate['template_id'] = 'unknown_template_v99';
        $badRes = $this->controller->execute($this->makeRequest('POST', $badTemplate, $this->alphaKey, 'idem-tpl-bad'));
        self::assertSame(400, $badRes->getStatusCode());
        $badJson = json_decode((string) $badRes->getContent(), true);
        self::assertSame('INVALID_TEMPLATE_ID', $badJson['error']['code']);
    }

    public function testRejectsUnauthenticatedForbiddenRoleSpoofedTenantAndCrossTenantIdor(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null, 'idem-unauth'));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbiddenRole = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->viewerKey, 'idem-viewer'));
        self::assertSame(403, $forbiddenRole->getStatusCode());

        $spoofedTenant = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-spoof', 'tenant_beta'));
        self::assertSame(403, $spoofedTenant->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id);
        self::assertSame(404, $idorShow->getStatusCode());

        $betaList = json_decode((string) $this->controller->index($this->makeRequest('GET', [], $this->betaKey))->getContent(), true);
        self::assertSame(0, $betaList['count']);
    }

    public function testOptimisticLockingVersionConflictAndMissingExpectedVersion(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-lock'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $missingVersion = $this->controller->update(
            $this->makeRequest('PUT', ['current_step' => 'map_fields'], $this->alphaKey),
            $id,
        );
        self::assertSame(400, $missingVersion->getStatusCode());

        $updOk = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'current_step' => 'map_fields'], $this->alphaKey),
            $id,
        );
        self::assertSame(200, $updOk->getStatusCode());

        $updConflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'current_step' => 'validate_rows'], $this->alphaKey),
            $id,
        );
        self::assertSame(409, $updConflict->getStatusCode());
        $conflictJson = json_decode((string) $updConflict->getContent(), true);
        self::assertSame('VERSION_CONFLICT', $conflictJson['error']['code']);
    }

    public function testDegradedFallbackSoftDeleteNoQuotaRefundAndNoResurrection(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg'));
        self::assertSame(201, $res->getStatusCode());

        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('local_template_draft', $json['data']['result']['fallback_mode']);

        $id = (string) $json['data']['id'];
        $del = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $del->getStatusCode());

        $delJson = json_decode((string) $del->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(
            404,
            $this->controller->update(
                $this->makeRequest('PUT', ['expected_version' => 1, 'current_step' => 'map_fields'], $this->alphaKey),
                $id,
            )->getStatusCode(),
        );
    }
}
