<?php

declare(strict_types=1);

namespace Tests\Production\Batch5;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Controllers\F21EdgeCacheController;
use App\Production\Batch5\Repositories\F21EdgeCacheRepository;
use App\Production\Batch5\Services\F21EdgeCacheService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F21EdgeCacheTest extends TestCase
{
    private Capsule $capsule;
    private F21EdgeCacheController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f21_alpha_secret_0001';
    private string $betaKey = 'inv_test_f21_beta_secret_0002';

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
        $schema->create('invoise_rj_perf_benchmark_runs_f21', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 64);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('optimized');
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
        $service = new F21EdgeCacheService(new F21EdgeCacheRepository(), $this->resilience);
        $this->controller = new F21EdgeCacheController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f21-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/edge-cache', $method, $body);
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
            'route_key' => 'GET:/api/v2/invoices/summary',
            'cache_ttl_seconds' => 120,
            'lru_capacity' => 2,
            'baseline_p95_ms' => 250,
            'optimized_p95_ms' => 100,
            'requests' => [
                ['cache_key' => 'k1', 'origin_ms' => 200],
                ['cache_key' => 'k1', 'origin_ms' => 200],
                ['cache_key' => 'k2', 'origin_ms' => 150],
                ['cache_key' => 'k3', 'origin_ms' => 150],
            ],
        ];
    }

    public function testSingleflightLruEvictionAndIdempotentReplay(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        self::assertSame(1, $json1['data']['result']['singleflight']['coalesced_count']);
        self::assertSame(3, $json1['data']['result']['singleflight']['origin_calls']);
        self::assertSame(1, $json1['data']['result']['lru_cache']['evictions']);
        self::assertTrue($json1['data']['result']['sla']['meets_sla']);
        self::assertSame(60.0, (float) $json1['data']['result']['sla']['p95_reduction_pct']);
        self::assertSame('com.meridian.r20.edge_caching_streaming_latency_optimization.v1', $json1['event']['type']);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertTrue($json2['replayed']);
    }

    public function testFailClosedAuthSpoofedHeaderAndCrossTenantIsolation(): void
    {
        self::assertSame(401, $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testOptimisticLockConflictAndDegradedFallbackAndSoftDelete(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg'));
        self::assertSame(201, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('stale_while_revalidate', $json['data']['status']);

        $id = (string) $json['data']['id'];
        self::assertSame(200, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'purged'], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(409, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'optimized'], $this->alphaKey), $id)->getStatusCode());

        $del = json_decode((string) $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id)->getContent(), true);
        self::assertSame(4, $del['data']['immutable_quota_consumed']);
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
    }
}
