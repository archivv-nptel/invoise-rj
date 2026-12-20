<?php

declare(strict_types=1);

namespace Tests\Production\Batch4;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Controllers\F16SdkV1Controller;
use App\Production\Batch4\Repositories\F16SdkV1Repository;
use App\Production\Batch4\Services\F16SdkV1Service;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F16SdkV1Test extends TestCase
{
    private Capsule $capsule;
    private F16SdkV1Controller $controller;
    private F16SdkV1Repository $repository;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f16_alpha_secret_0001';
    private string $betaKey = 'inv_test_f16_beta_secret_0002';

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
        $schema->create('invoise_rj_api_key_grants_f16', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 64);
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

        $this->repository = new F16SdkV1Repository();
        $this->resilience = new TenantResilienceGuard();
        $service = new F16SdkV1Service($this->repository, $this->resilience);
        $this->controller = new F16SdkV1Controller(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f16-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/sdk-v1', $method, $body);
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
            'contract_version' => 'internal.core.v1',
            'sdk_target' => 'typescript',
            'api_version' => '1.0.0',
            'key_label' => 'ci-client',
            'scopes' => ['billing:read', 'sdk:read'],
            'raw_api_key' => 'inv_live_raw_secret_material_should_never_persist',
            'openapi_digest' => hash('sha256', 'openapi-v1.0.0'),
        ];
    }

    public function testExecuteHashesApiKeyAndReplaysIdempotently(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        self::assertSame('tenant_alpha', $json1['data']['tenant_id']);
        self::assertStringNotContainsString('should_never_persist', (string) $res1->getContent());
        self::assertFalse($json1['data']['result']['api_key_grant']['plaintext_stored']);
        self::assertSame(hash('sha256', 'inv_live_raw_secret_material_should_never_persist'), $json1['data']['result']['api_key_grant']['key_sha256']);
        self::assertSame('com.meridian.r20.frozen_v1_0_openapi_grpc_typed_client_sdks.v1', $json1['event']['type']);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
    }

    public function testRejectsUnauthenticatedAndCrossTenantAccess(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null));
        self::assertSame(401, $unauth->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'spoofed_tenant');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        $idor = $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id);
        self::assertSame(404, $idor->getStatusCode());
    }

    public function testRejectsNonV1VersionAndOptimisticLockConflict(): void
    {
        $bad = $this->validPayload();
        $bad['api_version'] = '2.0.0';
        self::assertSame(422, $this->controller->execute($this->makeRequest('POST', $bad, $this->alphaKey, 'idem-bad'))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true);
        $id = (string) $created['data']['id'];

        $updOk = $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'revoked'], $this->alphaKey), $id);
        self::assertSame(200, $updOk->getStatusCode());

        $updConflict = $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'active'], $this->alphaKey), $id);
        self::assertSame(409, $updConflict->getStatusCode());
    }

    public function testDegradedFallbackAndSoftDeleteNoRefund(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg'));
        self::assertSame(201, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('cached_frozen_manifest', $json['data']['result']['fallback_mode']);

        $id = (string) $json['data']['id'];
        $del = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $del->getStatusCode());
        $delJson = json_decode((string) $del->getContent(), true);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
    }
}
