<?php

declare(strict_types=1);

namespace Tests\Production\Batch5;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Controllers\F23EmbeddedAnalyticsController;
use App\Production\Batch5\Repositories\F23EmbeddedAnalyticsRepository;
use App\Production\Batch5\Services\F23EmbeddedAnalyticsService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F23EmbeddedAnalyticsTest extends TestCase
{
    private Capsule $capsule;
    private F23EmbeddedAnalyticsService $service;
    private F23EmbeddedAnalyticsController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f23_alpha_secret_0001';
    private string $betaKey = 'inv_test_f23_beta_secret_0002';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch5-f23-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('f', 32)));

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
        $schema->create('invoise_rj_report_schedules_f23', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('active');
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
        $this->service = new F23EmbeddedAnalyticsService(new F23EmbeddedAnalyticsRepository(), $this->resilience);
        $this->controller = new F23EmbeddedAnalyticsController(new InvoiseAuthGuard(), $this->service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f23-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/r37-embedded-analytics-executive-dashboards', $method, $body);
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
            'contract_version' => 'contracts.bi.embed.jwt.v1',
            'dashboard_id' => 'exec_rev_overview_q4',
            'ttl_seconds' => 300,
            'cron_schedule' => '0 8 * * 1-5',
            'format' => 'embed',
            'rls_filters' => [
                'region' => 'us-east',
                'plan_tier' => 'enterprise',
            ],
        ];
    }

    public function testEmbedJwtMintVerifySlaAndIdempotentReplay(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        $token = (string) $json1['data']['result']['embed_token'];

        self::assertCount(3, explode('.', $token));
        self::assertTrue($this->service->verifyEmbedToken($token, 'tenant_alpha'));
        self::assertFalse($this->service->verifyEmbedToken($token, 'tenant_beta'));
        self::assertFalse($this->service->verifyEmbedToken($token . 'tampered', 'tenant_alpha'));
        self::assertTrue($json1['data']['result']['sla']['meets_sla']);
        self::assertSame(250, $json1['data']['result']['sla']['p95_target_ms']);
        self::assertSame('contracts.bi.embed.jwt.v1', $json1['data']['result']['contract_version']);
        self::assertSame('com.meridian.r20.r37_embedded_analytics_executive_dashboards.v1', $json1['event']['type']);
        self::assertSame('/api/v2/invoise_rj/r37-embedded-analytics-executive-dashboards', $json1['event']['source']);
        self::assertFalse($json1['replayed']);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);

        $listRes = $this->controller->index($this->makeRequest('GET', [], $this->alphaKey));
        self::assertSame(200, $listRes->getStatusCode());
        $listJson = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listJson['count']);
    }

    public function testSpoofedTenantRlsFilterIsForcefullyPinnedToAuthenticatedPrincipal(): void
    {
        $payload = $this->validPayload();
        $payload['rls_filters'] = [
            'tenant_id' => 'tenant_beta',
            'region' => 'eu-west',
        ];

        $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-rls-spoof'));
        self::assertSame(201, $res->getStatusCode());

        $json = json_decode((string) $res->getContent(), true);
        self::assertSame('tenant_alpha', $json['data']['payload']['rls_filters']['tenant_id']);
        self::assertSame('tenant_alpha', $json['data']['result']['rls_filters']['tenant_id']);
        self::assertTrue($json['data']['result']['tenant_rls_pinned']);
        self::assertTrue($json['data']['result']['spoofed_rls_tenant_overridden']);

        $token = (string) $json['data']['result']['embed_token'];
        self::assertTrue($this->service->verifyEmbedToken($token, 'tenant_alpha'));
        self::assertFalse($this->service->verifyEmbedToken($token, 'tenant_beta'));

        $parts = explode('.', $token);
        $padded = $parts[1] . str_repeat('=', (4 - (strlen($parts[1]) % 4)) % 4);
        $claims = json_decode((string) base64_decode(strtr($padded, '-_', '+/'), true), true);
        self::assertSame('tenant_alpha', $claims['tenant_id']);
        self::assertSame('tenant_alpha', $claims['rls']['tenant_id']);
        self::assertSame('eu-west', $claims['rls']['region']);
    }

    public function testTtlExceedsLimitAndInvalidCronOrFormatRejected(): void
    {
        $tooLong = $this->validPayload();
        $tooLong['ttl_seconds'] = 901;
        $resOver = $this->controller->execute($this->makeRequest('POST', $tooLong, $this->alphaKey, 'idem-ttl-901'));
        self::assertSame(422, $resOver->getStatusCode());
        $errOver = json_decode((string) $resOver->getContent(), true);
        self::assertSame('TTL_EXCEEDS_LIMIT', $errOver['error']['code']);

        $tooShort = $this->validPayload();
        $tooShort['ttl_seconds'] = 30;
        $resUnder = $this->controller->execute($this->makeRequest('POST', $tooShort, $this->alphaKey, 'idem-ttl-30'));
        self::assertSame(422, $resUnder->getStatusCode());

        $badCron = $this->validPayload();
        $badCron['cron_schedule'] = '0 8 * *';
        $resCron = $this->controller->execute($this->makeRequest('POST', $badCron, $this->alphaKey, 'idem-bad-cron'));
        self::assertSame(422, $resCron->getStatusCode());
        $errCron = json_decode((string) $resCron->getContent(), true);
        self::assertSame('INVALID_CRON_SCHEDULE', $errCron['error']['code']);

        $badFormat = $this->validPayload();
        $badFormat['format'] = 'xlsx';
        $resFmt = $this->controller->execute($this->makeRequest('POST', $badFormat, $this->alphaKey, 'idem-bad-fmt'));
        self::assertSame(422, $resFmt->getStatusCode());
        $errFmt = json_decode((string) $resFmt->getContent(), true);
        self::assertSame('INVALID_EXPORT_FORMAT', $errFmt['error']['code']);
    }

    public function testExpiredEmbedTokenFailsVerification(): void
    {
        $payload = $this->validPayload();
        $payload['ttl_seconds'] = 60;

        $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-exp-check'));
        self::assertSame(201, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);
        $token = (string) $json['data']['result']['embed_token'];

        self::assertTrue($this->service->verifyEmbedToken($token, 'tenant_alpha', time() + 10));
        self::assertFalse($this->service->verifyEmbedToken($token, 'tenant_alpha', time() + 120));
    }

    public function testFailClosedAuthSpoofedHeaderAndCrossTenantIdorIsolation(): void
    {
        self::assertSame(401, $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'format' => 'pdf'], $this->betaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testDegradedModeDeterministicFallbackIsTenantIsolated(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $resAlpha = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg-alpha'));
        self::assertSame(201, $resAlpha->getStatusCode());
        $jsonAlpha = json_decode((string) $resAlpha->getContent(), true);
        self::assertTrue($jsonAlpha['data']['degraded_fallback_used']);
        self::assertSame('degraded_snapshot', $jsonAlpha['data']['status']);
        self::assertTrue($jsonAlpha['data']['result']['degraded_fallback_used']);
        self::assertSame('cached_executive_kpi_snapshot', $jsonAlpha['data']['result']['fallback_mode']);
        self::assertTrue($jsonAlpha['data']['result']['cached_snapshot']['stale_safe']);
        self::assertTrue($this->service->verifyEmbedToken((string) $jsonAlpha['data']['result']['embed_token'], 'tenant_alpha'));

        $resBeta = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->betaKey, 'idem-live-beta'));
        self::assertSame(201, $resBeta->getStatusCode());
        $jsonBeta = json_decode((string) $resBeta->getContent(), true);
        self::assertFalse($jsonBeta['data']['degraded_fallback_used']);
        self::assertSame('live_embedded_bi_query', $jsonBeta['data']['result']['fallback_mode']);
    }

    public function testOptimisticLockConflictAndSoftDeleteNoQuotaRefundNoResurrection(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-crud'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $missingVer = $this->controller->update($this->makeRequest('PUT', ['format' => 'pdf'], $this->alphaKey), $id);
        self::assertSame(400, $missingVer->getStatusCode());

        $updated = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'format' => 'pdf', 'cron_schedule' => '*/30 * * * *', 'status' => 'paused'], $this->alphaKey),
            $id,
        );
        self::assertSame(200, $updated->getStatusCode());
        $updatedJson = json_decode((string) $updated->getContent(), true);
        self::assertSame(2, $updatedJson['data']['version']);
        self::assertSame('paused', $updatedJson['data']['status']);
        self::assertSame('pdf', $updatedJson['data']['result']['format']);
        self::assertSame('*/30 * * * *', $updatedJson['data']['result']['cron_schedule']);

        $conflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'format' => 'csv'], $this->alphaKey),
            $id,
        );
        self::assertSame(409, $conflict->getStatusCode());

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 2, 'status' => 'active'], $this->alphaKey), $id)->getStatusCode());
    }
}
