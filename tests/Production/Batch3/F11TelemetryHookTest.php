<?php

declare(strict_types=1);

namespace Tests\Production\Batch3;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Controllers\F11TelemetryHookController;
use App\Production\Batch3\Repositories\F11TelemetryHookRepository;
use App\Production\Batch3\Services\F11TelemetryHookService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F11TelemetryHookTest extends TestCase
{
    private Capsule $capsule;
    private F11TelemetryHookController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaWriteToken = 'inv_f11_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f11_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f11_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch3-f11-production-signing-secret-32b!');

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

        $this->capsule->schema()->create('invoise_rj_telemetry_slo_windows_f11', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 64);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('ingested');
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
            'id' => 'key_f11_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f11_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f11_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $service = new F11TelemetryHookService(new F11TelemetryHookRepository(), $this->resilience);
        $this->controller = new F11TelemetryHookController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'contracts.telemetry.otel.v1',
            'service_name' => 'invoise-billing-api',
            'sample_rate_bps' => 0,
            'latency_threshold_ms' => 500,
            'cost_anomaly_threshold_cents' => 1000,
            'slo_target_bps' => 9990,
            'spans' => [
                ['trace_id' => 'tr_healthy_1', 'status_code' => 200, 'latency_ms' => 40, 'cost_cents' => 1],
                ['trace_id' => 'tr_error_1', 'status_code' => 503, 'latency_ms' => 80, 'cost_cents' => 2, 'has_error' => true],
                ['trace_id' => 'tr_slow_1', 'status_code' => 200, 'latency_ms' => 920, 'cost_cents' => 2],
                ['trace_id' => 'tr_cost_1', 'status_code' => 200, 'latency_ms' => 35, 'cost_cents' => 2500],
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, array $body = [], array $headers = []): Request
    {
        $req = Request::create('/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook', $method, $body);
        foreach ($headers as $k => $v) {
            $req->headers->set($k, $v);
        }

        return $req;
    }

    public function test_adaptive_sampling_preserves_100pct_errors_latency_cost_anomalies_and_full_crud(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f11-001',
        ];

        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(201, $createRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createRes->headers->get('Cache-Control'));

        $created = json_decode((string) $createRes->getContent(), true);
        self::assertFalse($created['replayed']);
        self::assertSame(F11TelemetryHookService::EVENT_TYPE, $created['event']['type']);

        // Even with sample_rate_bps=0, error + high-latency + cost anomaly spans MUST be preserved (3 of 4 kept)
        $summary = $created['data']['result']['sampling_summary'];
        self::assertSame(4, $summary['total_spans']);
        self::assertSame(3, $summary['kept_count']);
        self::assertSame(1, $summary['dropped_count']);
        self::assertSame(1, $summary['error_preserved_count']);
        self::assertSame(1, $summary['high_latency_preserved_count']);
        self::assertSame(1, $summary['cost_anomaly_preserved_count']);
        self::assertTrue($created['data']['result']['slo']['alert_triggered']);

        // Idempotent replay -> 200
        $replayRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(200, $replayRes->getStatusCode());
        self::assertTrue(json_decode((string) $replayRes->getContent(), true)['replayed']);

        $recordId = (string) $created['data']['id'];

        // Optimistic lock update (version 1 -> 2)
        $updateRes = $this->controller->update(
            $this->makeRequest('PUT', $this->validPayload(['expected_version' => 1, 'sample_rate_bps' => 10000]), $headers),
            $recordId,
        );
        self::assertSame(200, $updateRes->getStatusCode());
        $updated = json_decode((string) $updateRes->getContent(), true);
        self::assertSame(2, $updated['data']['version']);
        self::assertSame(4, $updated['data']['result']['sampling_summary']['kept_count']);

        // Stale version -> 409
        $conflictRes = $this->controller->update(
            $this->makeRequest('PUT', $this->validPayload(['expected_version' => 1]), $headers),
            $recordId,
        );
        self::assertSame(409, $conflictRes->getStatusCode());

        // Soft delete preserves immutable quota ledger and blocks resurrection -> 404
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $headers), $recordId);
        self::assertSame(200, $delRes->getStatusCode());
        $ledgerUnits = (int) $this->capsule->getConnection()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant_alpha')
            ->sum('units_consumed');
        self::assertSame(4, $ledgerUnits);

        $resurrectRes = $this->controller->update(
            $this->makeRequest('PUT', $this->validPayload(['expected_version' => 2]), $headers),
            $recordId,
        );
        self::assertSame(404, $resurrectRes->getStatusCode());
    }

    public function test_rejects_invalid_contract_version_and_auth_idor_violations(): void
    {
        $badContract = $this->controller->execute($this->makeRequest('POST', $this->validPayload(['contract_version' => 'wrong.v0']), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f11-bad-contract',
        ]));
        self::assertSame(400, $badContract->getStatusCode());

        // Spoofed raw headers -> 401
        $spoof = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'x-tenant-id' => 'tenant_alpha',
            'x-actor-roles' => 'admin',
            'Idempotency-Key' => 'idem-f11-spoof',
        ]));
        self::assertSame(401, $spoof->getStatusCode());

        // Read-only key cannot write -> 403
        $ro = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
            'Idempotency-Key' => 'idem-f11-ro',
        ]));
        self::assertSame(403, $ro->getStatusCode());

        // Cross-tenant IDOR -> 404
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f11-idor',
        ]));
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
        ]), $recordId);
        self::assertSame(404, $idorRes->getStatusCode());
    }

    public function test_degraded_fallback_still_preserves_error_spans_and_isolates_tenants(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(['sample_rate_bps' => 10000]), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f11-degraded',
        ]));
        self::assertSame(201, $res->getStatusCode());
        $body = json_decode((string) $res->getContent(), true);
        self::assertTrue($body['data']['degraded_fallback_used']);
        self::assertSame('local_ring_buffer_fallback', $body['data']['result']['export_mode']);
        self::assertSame(1, $body['data']['result']['sampling_summary']['error_preserved_count']);

        // Beta tenant stays healthy
        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
            'Idempotency-Key' => 'idem-f11-beta',
        ]));
        self::assertSame(201, $betaRes->getStatusCode());
        self::assertFalse(json_decode((string) $betaRes->getContent(), true)['data']['degraded_fallback_used']);
    }
}
