<?php

declare(strict_types=1);

namespace Tests\Production\Batch5;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Controllers\F25FeatureFlagsController;
use App\Production\Batch5\Repositories\F25FeatureFlagsRepository;
use App\Production\Batch5\Services\F25FeatureFlagsService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F25FeatureFlagsTest extends TestCase
{
    private Capsule $capsule;
    private F25FeatureFlagsController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f25_alpha_secret_0001';
    private string $betaKey = 'inv_test_f25_beta_secret_0002';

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
        $schema->create('invoise_rj_experiment_assignments_f25', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('evaluated');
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
        $service = new F25FeatureFlagsService(new F25FeatureFlagsRepository(), $this->resilience);
        $this->controller = new F25FeatureFlagsController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f25-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/r16-feature-flags-controlled-rollout-sdk', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);

        return $req;
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'contracts.telemetry.otel.v1',
            'flag_key' => 'checkout_v2_rollout',
            'subject_id' => 'user_42',
            'rollout_bps' => 10000,
            'kill_switch' => false,
            'variants' => [
                ['key' => 'control', 'weight_bps' => 3000],
                ['key' => 'variant_a', 'weight_bps' => 4000],
                ['key' => 'variant_b', 'weight_bps' => 3000],
            ],
        ], $overrides);
    }

    public function testDeterministicStickyBucketingSlaAndIdempotentReplay(): void
    {
        $expectedBucket = ((int) hexdec(substr(hash('sha256', 'tenant_alpha:checkout_v2_rollout:user_42'), 0, 8))) % 10000;
        $expectedVariant = $expectedBucket < 3000 ? 'control' : ($expectedBucket < 7000 ? 'variant_a' : 'variant_b');

        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-sticky-1'));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        self::assertFalse($json1['replayed']);
        self::assertSame($expectedBucket, $json1['data']['result']['bucket']);
        self::assertSame('sha256', $json1['data']['result']['hash_algorithm']);
        self::assertTrue($json1['data']['result']['enabled']);
        self::assertSame($expectedVariant, $json1['data']['result']['assigned_variant']);
        self::assertSame('sticky_bucket', $json1['data']['result']['reason']);
        self::assertTrue($json1['data']['result']['sla']['meets_sla']);
        self::assertSame(2.0, (float) $json1['data']['result']['sla']['target_ms']);
        self::assertSame('com.meridian.r20.r16_feature_flags_controlled_rollout_sdk.v1', $json1['event']['type']);
        self::assertSame('/api/v2/invoise_rj/r16-feature-flags-controlled-rollout-sdk', $json1['event']['source']);

        // Distinct idempotency key for same subject yields identical deterministic sticky bucket & variant
        $resRepeat = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-sticky-2'));
        self::assertSame(201, $resRepeat->getStatusCode());
        $jsonRepeat = json_decode((string) $resRepeat->getContent(), true);
        self::assertSame($expectedBucket, $jsonRepeat['data']['result']['bucket']);
        self::assertSame($expectedVariant, $jsonRepeat['data']['result']['assigned_variant']);

        // Exact idempotency key replays with HTTP 200
        $resReplay = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-sticky-1'));
        self::assertSame(200, $resReplay->getStatusCode());
        $jsonReplay = json_decode((string) $resReplay->getContent(), true);
        self::assertTrue($jsonReplay['replayed']);
        self::assertSame($json1['data']['id'], $jsonReplay['data']['id']);
    }

    public function testKillSwitchAndOutsideRolloutEvaluation(): void
    {
        $killedRes = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['kill_switch' => true]), $this->alphaKey, 'idem-kill')
        );
        self::assertSame(201, $killedRes->getStatusCode());
        $killedJson = json_decode((string) $killedRes->getContent(), true);
        self::assertFalse($killedJson['data']['result']['enabled']);
        self::assertSame('off', $killedJson['data']['result']['assigned_variant']);
        self::assertSame('kill_switch', $killedJson['data']['result']['reason']);
        self::assertSame('killed', $killedJson['data']['status']);

        $outsideRes = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['rollout_bps' => 0, 'kill_switch' => false]), $this->alphaKey, 'idem-outside')
        );
        self::assertSame(201, $outsideRes->getStatusCode());
        $outsideJson = json_decode((string) $outsideRes->getContent(), true);
        self::assertFalse($outsideJson['data']['result']['enabled']);
        self::assertSame('control', $outsideJson['data']['result']['assigned_variant']);
        self::assertSame('outside_rollout', $outsideJson['data']['result']['reason']);
    }

    public function testRejectsInvalidVariantWeightSumWith422(): void
    {
        $underRes = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload([
                'variants' => [
                    ['key' => 'control', 'weight_bps' => 5000],
                    ['key' => 'treatment', 'weight_bps' => 4500],
                ],
            ]), $this->alphaKey, 'idem-bad-under')
        );
        self::assertSame(422, $underRes->getStatusCode());
        $underJson = json_decode((string) $underRes->getContent(), true);
        self::assertSame('INVALID_VARIANT_WEIGHTS', $underJson['error']['code']);

        $overRes = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload([
                'variants' => [
                    ['key' => 'control', 'weight_bps' => 6000],
                    ['key' => 'treatment', 'weight_bps' => 5000],
                ],
            ]), $this->alphaKey, 'idem-bad-over')
        );
        self::assertSame(422, $overRes->getStatusCode());
        $overJson = json_decode((string) $overRes->getContent(), true);
        self::assertSame('INVALID_VARIANT_WEIGHTS', $overJson['error']['code']);
    }

    public function testFailClosedAuthSpoofedHeaderAndCrossTenantIsolation(): void
    {
        self::assertSame(401, $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'kill_switch' => true], $this->betaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->betaKey), $id)->getStatusCode());

        $alphaList = json_decode((string) $this->controller->index($this->makeRequest('GET', [], $this->alphaKey))->getContent(), true);
        $betaList = json_decode((string) $this->controller->index($this->makeRequest('GET', [], $this->betaKey))->getContent(), true);
        self::assertSame(1, $alphaList['count']);
        self::assertSame(0, $betaList['count']);
    }

    public function testOptimisticLockConflictAndSoftDeleteNoQuotaRefundNoResurrection(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-lock'));
        self::assertSame(201, $res->getStatusCode());
        $created = json_decode((string) $res->getContent(), true);
        $id = (string) $created['data']['id'];

        $updRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'kill_switch' => true], $this->alphaKey),
            $id
        );
        self::assertSame(200, $updRes->getStatusCode());
        $updJson = json_decode((string) $updRes->getContent(), true);
        self::assertSame(2, $updJson['data']['version']);
        self::assertSame('off', $updJson['data']['result']['assigned_variant']);
        self::assertSame('kill_switch', $updJson['data']['result']['reason']);

        // Stale expected_version -> 409 conflict
        $conflictRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'kill_switch' => false], $this->alphaKey),
            $id
        );
        self::assertSame(409, $conflictRes->getStatusCode());

        // Soft delete keeps immutable quota (no refund) and blocks reads & resurrection
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 2, 'kill_switch' => false], $this->alphaKey),
            $id
        )->getStatusCode());
    }

    public function testDegradedTenantForcesSafeDefaultControlFallback(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg-alpha'));
        self::assertSame(201, $alphaRes->getStatusCode());
        $alphaJson = json_decode((string) $alphaRes->getContent(), true);
        self::assertTrue($alphaJson['data']['degraded_fallback_used']);
        self::assertTrue($alphaJson['data']['result']['degraded_fallback_used']);
        self::assertSame('safe_default_control', $alphaJson['data']['result']['fallback_mode']);
        self::assertFalse($alphaJson['data']['result']['enabled']);
        self::assertSame('control', $alphaJson['data']['result']['assigned_variant']);

        // Degradation is strictly tenant-scoped; tenant_beta continues normal evaluation
        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->betaKey, 'idem-deg-beta'));
        self::assertSame(201, $betaRes->getStatusCode());
        $betaJson = json_decode((string) $betaRes->getContent(), true);
        self::assertFalse($betaJson['data']['degraded_fallback_used']);
        self::assertTrue($betaJson['data']['result']['enabled']);
        self::assertSame('sticky_bucket', $betaJson['data']['result']['reason']);
    }
}
