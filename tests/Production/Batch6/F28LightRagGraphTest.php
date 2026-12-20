<?php

declare(strict_types=1);

namespace Tests\Production\Batch6;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Controllers\F28LightRagGraphController;
use App\Production\Batch6\Repositories\F28LightRagGraphRepository;
use App\Production\Batch6\Services\F28LightRagGraphService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F28LightRagGraphTest extends TestCase
{
    private Capsule $capsule;
    private F28LightRagGraphController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f28_alpha_secret_0001';
    private string $alphaReadKey = 'inv_test_f28_alpha_read_0002';
    private string $betaKey = 'inv_test_f28_beta_secret_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch6-test-signing-secret-0123456789abcdef');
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
        $schema->create('invoise_rj_graph_sync_entities_f28', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('enriched');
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
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_f28',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_read_f28',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha_ro',
            'key_name' => 'Alpha Read Only',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadKey),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta_f28',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F28LightRagGraphService(new F28LightRagGraphRepository(), $this->resilience);
        $this->controller = new F28LightRagGraphController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f28-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/lightrag-graph', $method, $body);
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
            'contract_version' => 'contracts.rag.graph.http.v1',
            'query' => 'GST invoice tax',
            'max_hops' => 2,
            'enforce_dag' => true,
            'entities' => [
                ['id' => 'e_inv', 'type' => 'document', 'label' => 'GST Invoice', 'text' => 'Tax invoice with GST breakdown'],
                ['id' => 'e_vendor', 'type' => 'party', 'label' => 'Vendor Entity', 'text' => 'Registered supplier'],
                ['id' => 'e_ledger', 'type' => 'account', 'label' => 'Payable Ledger', 'text' => 'General ledger posting'],
                ['id' => 'e_noise', 'type' => 'other', 'label' => 'Unrelated Note', 'text' => 'Office lunch receipt'],
            ],
            'edges' => [
                ['source' => 'e_inv', 'target' => 'e_vendor', 'relation' => 'issued_by', 'weight' => 0.9],
                ['source' => 'e_vendor', 'target' => 'e_ledger', 'relation' => 'posts_to', 'weight' => 0.8],
            ],
        ];
    }

    public function testHappyPathTwoHopHybridGraphRankingAndSla(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $json = json_decode((string) $res->getContent(), true);
        self::assertFalse($json['replayed']);
        self::assertSame('com.meridian.r20.r42_lightrag_multi_hop_context_enrichment.v1', $json['event']['type']);
        self::assertSame('enriched', $json['data']['status']);

        $result = $json['data']['result'];
        self::assertSame('OWN-08', $result['contract_id']);
        self::assertSame(2, $result['effective_max_hops']);
        self::assertFalse($result['degraded_fallback_used']);
        self::assertTrue($result['sla_met']);
        self::assertSame(64, strlen((string) $result['graph_digest']));

        $enriched = $result['enriched_context'];
        self::assertCount(3, $enriched);
        self::assertSame('e_inv', $enriched[0]['id']);
        self::assertSame(0, $enriched[0]['hop']);
        self::assertEqualsWithDelta(1.0, (float) $enriched[0]['score'], 0.0001);

        self::assertSame('e_vendor', $enriched[1]['id']);
        self::assertSame(1, $enriched[1]['hop']);
        self::assertEqualsWithDelta(0.675, (float) $enriched[1]['score'], 0.0001);

        self::assertSame('e_ledger', $enriched[2]['id']);
        self::assertSame(2, $enriched[2]['hop']);
        self::assertEqualsWithDelta(0.405, (float) $enriched[2]['score'], 0.0001);
        self::assertSame(['e_inv', 'e_vendor', 'e_ledger'], $enriched[2]['path']);
    }

    public function testDagCycleDetectionRejectedWith400(): void
    {
        $payload = $this->validPayload();
        $payload['edges'][] = ['source' => 'e_ledger', 'target' => 'e_inv', 'relation' => 'reconciles', 'weight' => 0.5];

        $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-cycle'));
        self::assertSame(400, $res->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $json = json_decode((string) $res->getContent(), true);
        self::assertSame('GRAPH_CYCLE_DETECTED', $json['error']['code']);
    }

    public function testDanglingEdgeRejectedWith400(): void
    {
        $payload = $this->validPayload();
        $payload['edges'][] = ['source' => 'e_inv', 'target' => 'e_missing', 'relation' => 'references', 'weight' => 0.7];

        $res = $this->controller->execute($this->makeRequest('POST', $payload, $this->alphaKey, 'idem-dangling'));
        self::assertSame(400, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);
        self::assertSame('DANGLING_EDGE', $json['error']['code']);
    }

    public function testIdempotentReplayReturns200(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-replay'));
        self::assertSame(201, $res1->getStatusCode());
        $json1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-replay'));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);

        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
        self::assertSame($json1['data']['result']['graph_digest'], $json2['data']['result']['graph_digest']);
    }

    public function testOptimisticLockConflictReturns409AndUpdateIncrementsVersion(): void
    {
        $created = json_decode(
            (string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-opt'))->getContent(),
            true,
        );
        $id = (string) $created['data']['id'];

        $okUpdate = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'max_hops' => 1], $this->alphaKey),
            $id,
        );
        self::assertSame(200, $okUpdate->getStatusCode());
        $updatedJson = json_decode((string) $okUpdate->getContent(), true);
        self::assertSame(2, $updatedJson['data']['version']);
        self::assertSame(1, $updatedJson['data']['result']['effective_max_hops']);
        self::assertCount(2, $updatedJson['data']['result']['enriched_context']);

        $conflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'max_hops' => 3], $this->alphaKey),
            $id,
        );
        self::assertSame(409, $conflict->getStatusCode());
        $conflictJson = json_decode((string) $conflict->getContent(), true);
        self::assertSame('VERSION_CONFLICT', $conflictJson['error']['code']);
    }

    public function testCrossTenantIdorIsolationAndSpoofedHeader(): void
    {
        $created = json_decode(
            (string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(),
            true,
        );
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testSoftDeletePreservesQuotaLedgerAndPreventsResurrection(): void
    {
        $created = json_decode(
            (string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-del'))->getContent(),
            true,
        );
        $id = (string) $created['data']['id'];

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(4, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(
            404,
            $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'max_hops' => 2], $this->alphaKey), $id)->getStatusCode(),
        );
    }

    public function testDegradedFallbackRestrictsToLocalLexicalMatching(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg'));
        self::assertSame(201, $res->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('degraded_lexical', $json['data']['status']);
        self::assertTrue($json['data']['result']['degraded_fallback_used']);
        self::assertSame(1, $json['data']['result']['effective_max_hops']);
        self::assertCount(1, $json['data']['result']['enriched_context']);
        self::assertSame('e_inv', $json['data']['result']['enriched_context'][0]['id']);
    }

    public function testFailClosedAuthMissingKeyAndInsufficientScope(): void
    {
        $missing = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null, 'idem-401'));
        self::assertSame(401, $missing->getStatusCode());
        self::assertStringContainsString('no-store', (string) $missing->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaReadKey, 'idem-403'));
        self::assertSame(403, $forbidden->getStatusCode());
        self::assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
