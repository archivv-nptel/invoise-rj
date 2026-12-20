<?php

declare(strict_types=1);

namespace Tests\Production\Batch3;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Controllers\F15CiQualitySuiteController;
use App\Production\Batch3\Repositories\F15CiQualitySuiteRepository;
use App\Production\Batch3\Services\F15CiQualitySuiteService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F15CiQualitySuiteTest extends TestCase
{
    private Capsule $capsule;
    private F15CiQualitySuiteController $controller;
    private TenantResilienceGuard $resilience;
    private string $signingSecret = 'batch3-f15-production-signing-secret-32b!';
    private string $alphaWriteToken = 'inv_f15_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f15_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f15_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . $this->signingSecret);

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $this->capsule->schema()->create('invoise_api_keys', function (Blueprint $table): void {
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

        $this->capsule->schema()->create('invoise_rj_ci_quality_snapshots_f15', function (Blueprint $table): void {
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
            $table->timestamp('deleted_at')->nullable();
            $table->timestamps();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $this->capsule->schema()->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_f15_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f15_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f15_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $service = new F15CiQualitySuiteService(new F15CiQualitySuiteRepository(), $this->resilience);
        $this->controller = new F15CiQualitySuiteController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => F15CiQualitySuiteService::CONTRACT_VERSION,
            'pipeline_run_id' => 'ci_run_2026_12_18_001',
            'git_sha' => 'a1b2c3d4e5f60718',
            'baseline_schema' => [
                'invoice_id' => ['type' => 'string', 'required' => true],
                'total_cents' => ['type' => 'integer', 'required' => true],
                'memo' => ['type' => 'string', 'required' => false],
            ],
            'candidate_schema' => [
                'invoice_id' => ['type' => 'string', 'required' => true],
                'total_cents' => ['type' => 'integer', 'required' => true],
                'memo' => ['type' => 'string', 'required' => false],
                'tags' => ['type' => 'array', 'required' => false],
            ],
            'idor_probes' => [
                [
                    'actor_tenant' => 'tenant_alpha',
                    'resource_tenant' => 'tenant_alpha',
                    'action' => 'GET /invoices/inv_1',
                    'observed_status' => 200,
                ],
                [
                    'actor_tenant' => 'tenant_alpha',
                    'resource_tenant' => 'tenant_beta',
                    'action' => 'GET /invoices/inv_2',
                    'observed_status' => 404,
                ],
                [
                    'actor_tenant' => 'tenant_beta',
                    'resource_tenant' => 'tenant_alpha',
                    'action' => 'DELETE /invoices/inv_1',
                    'observed_status' => 403,
                ],
            ],
            'runtime_seconds' => 185.5,
            'skipped_tests' => 0,
            'load_profile' => [
                'vus' => 100,
                'p95_ms' => 142.3,
                'error_rate' => 0.0005,
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, array $body = [], array $headers = []): Request
    {
        $req = Request::create(F15CiQualitySuiteService::SOURCE, $method, $body);
        foreach ($headers as $k => $v) {
            $req->headers->set($k, $v);
        }

        return $req;
    }

    public function test_full_crud_passing_gate_idempotency_optimistic_lock_and_immutable_quota(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-001',
        ];

        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(201, $createRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createRes->headers->get('Cache-Control'));

        $created = json_decode((string) $createRes->getContent(), true);
        self::assertFalse($created['replayed']);
        self::assertSame(F15CiQualitySuiteService::EVENT_TYPE, $created['event']['type']);
        self::assertSame(F15CiQualitySuiteService::SOURCE, $created['event']['source']);
        self::assertSame('passed', $created['data']['result']['gate_status']);
        self::assertTrue($created['data']['result']['contract_passed']);
        self::assertSame([], $created['data']['result']['breaking_drifts']);
        self::assertTrue($created['data']['result']['idor_passed']);
        self::assertSame([], $created['data']['result']['idor_breaches']);
        self::assertTrue($created['data']['result']['sla_passed']);
        self::assertTrue($created['data']['result']['zero_skipped_passed']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', (string) $created['data']['result']['snapshot_digest_sha256']);

        // Idempotent replay returns 200 without duplicating quota
        $replayRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(200, $replayRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $replayRes->headers->get('Cache-Control'));
        $replayed = json_decode((string) $replayRes->getContent(), true);
        self::assertTrue($replayed['replayed']);
        self::assertSame($created['data']['id'], $replayed['data']['id']);

        $recordId = (string) $created['data']['id'];

        // List & Get
        $listRes = $this->controller->index($this->makeRequest('GET', ['limit' => '10'], [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
        ]));
        self::assertSame(200, $listRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        $listed = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listed['count']);

        $showRes = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
        ]), $recordId);
        self::assertSame(200, $showRes->getStatusCode());
        self::assertSame($recordId, json_decode((string) $showRes->getContent(), true)['data']['id']);

        // Optimistic lock update (valid version 1 -> 2)
        $updatePayload = $this->validPayload(['expected_version' => 1, 'runtime_seconds' => 210.0]);
        $updateRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(200, $updateRes->getStatusCode());
        $updated = json_decode((string) $updateRes->getContent(), true);
        self::assertSame(2, $updated['data']['version']);
        self::assertSame(210, (int) $updated['data']['result']['runtime_seconds']);

        // Stale expected_version -> 409 VERSION_CONFLICT
        $staleRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(409, $staleRes->getStatusCode());
        self::assertStringContainsString('VERSION_CONFLICT', (string) $staleRes->getContent());

        // Soft delete preserves immutable quota ledger and blocks resurrection
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $headers), $recordId);
        self::assertSame(200, $delRes->getStatusCode());
        $ledgerSum = (int) $this->capsule->getConnection()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant_alpha')
            ->sum('units_consumed');
        self::assertSame(3, $ledgerSum);

        $resurrectPayload = $this->validPayload(['expected_version' => 2]);
        $resurrectRes = $this->controller->update($this->makeRequest('PUT', $resurrectPayload, $headers), $recordId);
        self::assertSame(404, $resurrectRes->getStatusCode());

        $afterDelShow = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
        ]), $recordId);
        self::assertSame(404, $afterDelShow->getStatusCode());
    }

    public function test_detects_breaking_openapi_schema_drifts_removed_type_change_and_newly_required(): void
    {
        $payload = $this->validPayload([
            'baseline_schema' => [
                'invoice_id' => ['type' => 'string', 'required' => true],
                'total_cents' => ['type' => 'integer', 'required' => true],
                'memo' => ['type' => 'string', 'required' => false],
                'legacy_code' => ['type' => 'string', 'required' => false],
            ],
            'candidate_schema' => [
                'invoice_id' => ['type' => 'string', 'required' => true],
                'total_cents' => ['type' => 'string', 'required' => true],
                'memo' => ['type' => 'string', 'required' => true],
                'tax_region' => ['type' => 'string', 'required' => true],
            ],
        ]);

        $res = $this->controller->execute($this->makeRequest('POST', $payload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-drift',
        ]));
        self::assertSame(201, $res->getStatusCode());

        $body = json_decode((string) $res->getContent(), true);
        $result = $body['data']['result'];
        self::assertFalse($result['contract_passed']);
        self::assertSame('failed', $result['gate_status']);
        self::assertCount(4, $result['breaking_drifts']);

        $reasonsByField = [];
        foreach ($result['breaking_drifts'] as $drift) {
            $reasonsByField[(string) $drift['field']] = (string) $drift['reason'];
        }
        self::assertSame('field_removed', $reasonsByField['legacy_code']);
        self::assertSame('type_changed', $reasonsByField['total_cents']);
        self::assertSame('newly_required', $reasonsByField['memo']);
        self::assertSame('newly_required', $reasonsByField['tax_region']);
    }

    public function test_flags_cross_tenant_idor_breaches_on_200_and_201_responses(): void
    {
        $payload = $this->validPayload([
            'idor_probes' => [
                [
                    'actor_tenant' => 'tenant_alpha',
                    'resource_tenant' => 'tenant_alpha',
                    'action' => 'GET /invoices/1',
                    'observed_status' => 200,
                ],
                [
                    'actor_tenant' => 'tenant_alpha',
                    'resource_tenant' => 'tenant_beta',
                    'action' => 'GET /invoices/2',
                    'observed_status' => 200,
                ],
                [
                    'actor_tenant' => 'tenant_beta',
                    'resource_tenant' => 'tenant_alpha',
                    'action' => 'POST /invoices/1/refund',
                    'observed_status' => 201,
                ],
                [
                    'actor_tenant' => 'tenant_beta',
                    'resource_tenant' => 'tenant_alpha',
                    'action' => 'DELETE /invoices/1',
                    'observed_status' => 403,
                ],
            ],
        ]);

        $res = $this->controller->execute($this->makeRequest('POST', $payload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-idor-breach',
        ]));
        self::assertSame(201, $res->getStatusCode());

        $result = json_decode((string) $res->getContent(), true)['data']['result'];
        self::assertFalse($result['idor_passed']);
        self::assertSame('failed', $result['gate_status']);
        self::assertCount(2, $result['idor_breaches']);
        self::assertSame(200, $result['idor_breaches'][0]['observed_status']);
        self::assertSame(201, $result['idor_breaches'][1]['observed_status']);
        self::assertSame('critical', $result['idor_breaches'][0]['severity']);
    }

    public function test_fails_gate_when_runtime_exceeds_480s_sla_or_skipped_tests_nonzero(): void
    {
        $slaExceeded = $this->controller->execute($this->makeRequest('POST', $this->validPayload([
            'runtime_seconds' => 481.0,
            'skipped_tests' => 0,
        ]), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-sla-fail',
        ]));
        self::assertSame(201, $slaExceeded->getStatusCode());
        $slaResult = json_decode((string) $slaExceeded->getContent(), true)['data']['result'];
        self::assertFalse($slaResult['sla_passed']);
        self::assertTrue($slaResult['zero_skipped_passed']);
        self::assertSame('failed', $slaResult['gate_status']);

        $skippedFail = $this->controller->execute($this->makeRequest('POST', $this->validPayload([
            'runtime_seconds' => 120.0,
            'skipped_tests' => 2,
        ]), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-skip-fail',
        ]));
        self::assertSame(201, $skippedFail->getStatusCode());
        $skipResult = json_decode((string) $skippedFail->getContent(), true)['data']['result'];
        self::assertTrue($skipResult['sla_passed']);
        self::assertFalse($skipResult['zero_skipped_passed']);
        self::assertSame('failed', $skipResult['gate_status']);
    }

    public function test_snapshot_digest_sha256_is_deterministic_across_field_order(): void
    {
        $firstRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-det-1',
        ]));
        self::assertSame(201, $firstRes->getStatusCode());

        $reorderedPayload = $this->validPayload([
            'baseline_schema' => [
                'memo' => ['type' => 'string', 'required' => false],
                'total_cents' => ['type' => 'integer', 'required' => true],
                'invoice_id' => ['type' => 'string', 'required' => true],
            ],
            'candidate_schema' => [
                'tags' => ['type' => 'array', 'required' => false],
                'memo' => ['type' => 'string', 'required' => false],
                'total_cents' => ['type' => 'integer', 'required' => true],
                'invoice_id' => ['type' => 'string', 'required' => true],
            ],
        ]);
        $secondRes = $this->controller->execute($this->makeRequest('POST', $reorderedPayload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-det-2',
        ]));
        self::assertSame(201, $secondRes->getStatusCode());

        $digest1 = json_decode((string) $firstRes->getContent(), true)['data']['result']['snapshot_digest_sha256'];
        $digest2 = json_decode((string) $secondRes->getContent(), true)['data']['result']['snapshot_digest_sha256'];
        self::assertSame($digest1, $digest2);
    }

    public function test_ses2_degraded_fallback_skips_load_stage_with_per_tenant_isolation(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-degraded-alpha',
        ]));
        self::assertSame(201, $alphaRes->getStatusCode());
        $alphaBody = json_decode((string) $alphaRes->getContent(), true);
        self::assertTrue($alphaBody['data']['degraded_fallback_used']);
        self::assertTrue($alphaBody['data']['result']['degraded_fallback_used']);
        self::assertTrue($alphaBody['data']['result']['load_stage_skipped_degraded']);
        self::assertFalse($alphaBody['data']['result']['load_stage']['executed']);
        self::assertTrue($alphaBody['data']['result']['contract_passed']);
        self::assertTrue($alphaBody['data']['result']['idor_passed']);
        self::assertSame('passed_degraded', $alphaBody['data']['status']);

        // Beta tenant remains unaffected (strict per-tenant isolation)
        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
            'Idempotency-Key' => 'idem-f15-healthy-beta',
        ]));
        self::assertSame(201, $betaRes->getStatusCode());
        $betaBody = json_decode((string) $betaRes->getContent(), true);
        self::assertFalse($betaBody['data']['degraded_fallback_used']);
        self::assertFalse($betaBody['data']['result']['load_stage_skipped_degraded']);
        self::assertTrue($betaBody['data']['result']['load_stage']['executed']);
    }

    public function test_enforces_fail_closed_auth_rbac_cross_tenant_idor_and_rate_limiting(): void
    {
        // Spoofed raw headers without valid Bearer token -> 401
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'x-tenant-id' => 'tenant_alpha',
            'x-actor-id' => 'spoofed_admin',
            'x-actor-roles' => 'admin,billing:write',
            'Idempotency-Key' => 'idem-f15-spoof',
        ]));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        // Read-only key cannot write -> 403
        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
            'Idempotency-Key' => 'idem-f15-ro',
        ]));
        self::assertSame(403, $forbidden->getStatusCode());
        self::assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        // Cross-tenant IDOR: beta cannot read, update, or delete alpha's snapshot -> 404
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-tenant-iso',
        ]));
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        $betaHeaders = ['Authorization' => 'Bearer ' . $this->betaWriteToken];
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $betaHeaders), $recordId)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', $this->validPayload(['expected_version' => 1]), $betaHeaders), $recordId)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $betaHeaders), $recordId)->getStatusCode());

        // Per-tenant rate limit -> 429
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightCtrl = new F15CiQualitySuiteController(
            new InvoiseAuthGuard(),
            new F15CiQualitySuiteService(new F15CiQualitySuiteRepository(), $tightGuard),
        );
        $first = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-rl-1',
        ]));
        self::assertSame(201, $first->getStatusCode());
        $second = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-rl-2',
        ]));
        self::assertSame(429, $second->getStatusCode());
        self::assertStringContainsString('no-store', (string) $second->headers->get('Cache-Control'));
    }

    public function test_rejects_invalid_core_v1_contract_payloads_with_400(): void
    {
        $authHeaders = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f15-invalid-1',
        ];

        // Unsupported contract_version -> 400
        $badVersion = $this->controller->execute($this->makeRequest('POST', $this->validPayload([
            'contract_version' => 'external.v2',
        ]), $authHeaders));
        self::assertSame(400, $badVersion->getStatusCode());
        self::assertStringContainsString('UNSUPPORTED_CONTRACT_VERSION', (string) $badVersion->getContent());

        // Missing Idempotency-Key -> 400
        $missingIdem = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
        ]));
        self::assertSame(400, $missingIdem->getStatusCode());
        self::assertStringContainsString('MISSING_IDEMPOTENCY_KEY', (string) $missingIdem->getContent());

        // Empty idor_probes -> 400
        $emptyProbes = $this->controller->execute($this->makeRequest('POST', $this->validPayload([
            'idor_probes' => [],
        ]), $authHeaders));
        self::assertSame(400, $emptyProbes->getStatusCode());
        self::assertStringContainsString('INVALID_IDOR_PROBES', (string) $emptyProbes->getContent());

        // Missing expected_version on update -> 400
        $missingVer = $this->controller->update($this->makeRequest('PUT', $this->validPayload(), $authHeaders), 'f15_nonexistent');
        self::assertSame(400, $missingVer->getStatusCode());
        self::assertStringContainsString('MISSING_EXPECTED_VERSION', (string) $missingVer->getContent());
    }
}
