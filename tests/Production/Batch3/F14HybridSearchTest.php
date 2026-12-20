<?php

declare(strict_types=1);

namespace Tests\Production\Batch3;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Controllers\F14HybridSearchController;
use App\Production\Batch3\Repositories\F14HybridSearchRepository;
use App\Production\Batch3\Services\F14HybridSearchService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F14HybridSearchTest extends TestCase
{
    private Capsule $capsule;
    private F14HybridSearchController $controller;
    private TenantResilienceGuard $resilience;
    private string $signingSecret = 'batch3-f14-production-signing-secret-32b!';
    private string $alphaWriteToken = 'inv_f14_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f14_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f14_beta_write_secret_token_003';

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

        $this->capsule->schema()->create('invoise_rj_search_sync_checkpoints_f14', function (Blueprint $table): void {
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
            'id' => 'key_f14_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f14_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f14_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $service = new F14HybridSearchService(new F14HybridSearchRepository(), $this->resilience);
        $this->controller = new F14HybridSearchController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(string $tenantId = 'tenant_alpha', array $overrides = []): array
    {
        return array_merge([
            'contract' => F14HybridSearchService::CONTRACT_ID,
            'query' => 'enterprise invoice tax reconciliation',
            'query_embedding' => [0.9, 0.1, 0.0, 0.2],
            'top_k' => 2,
            'sync_cursor' => 'cursor_2026_12_18_001',
            'documents' => [
                [
                    'doc_id' => 'doc_alpha_best',
                    'tenant_id' => $tenantId,
                    'text' => 'enterprise invoice tax reconciliation ledger audit report',
                    'embedding' => [0.88, 0.12, 0.01, 0.19],
                ],
                [
                    'doc_id' => 'doc_alpha_mid',
                    'tenant_id' => $tenantId,
                    'text' => 'monthly invoice billing summary',
                    'embedding' => [0.4, 0.6, 0.2, 0.1],
                ],
                [
                    'doc_id' => 'doc_alpha_low',
                    'tenant_id' => $tenantId,
                    'text' => 'office catering lunch receipt',
                    'embedding' => [-0.5, 0.1, 0.9, -0.2],
                ],
                [
                    'doc_id' => 'doc_cross_tenant_secret',
                    'tenant_id' => $tenantId === 'tenant_alpha' ? 'tenant_beta' : 'tenant_alpha',
                    'text' => 'enterprise invoice tax reconciliation enterprise invoice tax reconciliation',
                    'embedding' => [0.9, 0.1, 0.0, 0.2],
                ],
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, array $body = [], array $headers = []): Request
    {
        $req = Request::create(F14HybridSearchService::SOURCE, $method, $body);
        foreach ($headers as $k => $v) {
            $req->headers->set($k, $v);
        }

        return $req;
    }

    public function test_full_crud_idempotency_optimistic_lock_soft_delete_and_immutable_quota(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-crud-001',
        ];

        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(201, $createRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createRes->headers->get('Cache-Control'));

        $created = json_decode((string) $createRes->getContent(), true);
        self::assertFalse($created['replayed']);
        self::assertSame(F14HybridSearchService::EVENT_TYPE, $created['event']['type']);
        self::assertSame(F14HybridSearchService::SOURCE, $created['event']['source']);
        self::assertSame(F14HybridSearchService::CONTRACT_ID, $created['data']['result']['contract']);
        self::assertSame(3, $created['data']['result']['indexed_doc_count']);
        self::assertStringStartsWith('chk_', (string) $created['data']['result']['checkpoint_cursor']);

        // Idempotent replay returns 200 without duplicating quota
        $replayRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(200, $replayRes->getStatusCode());
        $replayed = json_decode((string) $replayRes->getContent(), true);
        self::assertTrue($replayed['replayed']);
        self::assertSame($created['data']['id'], $replayed['data']['id']);

        $recordId = (string) $created['data']['id'];

        // List & Get with read-only key
        $readHeaders = ['Authorization' => 'Bearer ' . $this->alphaReadToken];
        $listRes = $this->controller->index($this->makeRequest('GET', ['limit' => '10'], $readHeaders));
        self::assertSame(200, $listRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        self::assertSame(1, json_decode((string) $listRes->getContent(), true)['count']);

        $showRes = $this->controller->show($this->makeRequest('GET', [], $readHeaders), $recordId);
        self::assertSame(200, $showRes->getStatusCode());
        self::assertSame($recordId, json_decode((string) $showRes->getContent(), true)['data']['id']);

        // Optimistic lock update (v1 -> v2)
        $updatePayload = $this->validPayload('tenant_alpha', ['expected_version' => 1, 'top_k' => 3]);
        $updateRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(200, $updateRes->getStatusCode());
        $updated = json_decode((string) $updateRes->getContent(), true);
        self::assertSame(2, $updated['data']['version']);
        self::assertCount(3, $updated['data']['result']['hits']);

        // Stale expected_version -> 409 VERSION_CONFLICT
        $staleRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(409, $staleRes->getStatusCode());

        // Soft delete preserves immutable quota ledger and blocks resurrection
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $headers), $recordId);
        self::assertSame(200, $delRes->getStatusCode());
        $ledgerSum = (int) $this->capsule->getConnection()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant_alpha')
            ->sum('units_consumed');
        self::assertSame(3, $ledgerSum);

        $resurrectRes = $this->controller->update(
            $this->makeRequest('PUT', $this->validPayload('tenant_alpha', ['expected_version' => 2]), $headers),
            $recordId,
        );
        self::assertSame(404, $resurrectRes->getStatusCode());
    }

    public function test_strict_tenant_prefilter_prevents_cross_tenant_document_leakage(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload('tenant_alpha', ['top_k' => 10]), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-prefilter-001',
        ]));

        self::assertSame(201, $res->getStatusCode());
        $result = json_decode((string) $res->getContent(), true)['data']['result'];
        $hitIds = array_column($result['hits'], 'doc_id');

        self::assertNotContains('doc_cross_tenant_secret', $hitIds);
        self::assertSame(3, $result['indexed_doc_count']);
        self::assertSame(1, $result['cross_tenant_excluded_count']);
        self::assertSame(['doc_alpha_best', 'doc_alpha_mid', 'doc_alpha_low'], $hitIds);
    }

    public function test_bm25_int8_quantized_ann_and_reciprocal_rank_fusion_math(): void
    {
        $payload = $this->validPayload('tenant_alpha', [
            'top_k' => 4,
            'documents' => [
                [
                    'doc_id' => 'doc_lex_winner',
                    'tenant_id' => 'tenant_alpha',
                    'text' => 'enterprise invoice tax reconciliation tax reconciliation',
                    'embedding' => [-0.9, -0.1, 0.0, -0.2],
                ],
                [
                    'doc_id' => 'doc_vec_winner',
                    'tenant_id' => 'tenant_alpha',
                    'text' => 'unrelated catering receipt',
                    'embedding' => [0.9, 0.1, 0.0, 0.2],
                ],
                [
                    'doc_id' => 'doc_both_strong',
                    'tenant_id' => 'tenant_alpha',
                    'text' => 'enterprise invoice tax reconciliation',
                    'embedding' => [0.89, 0.11, 0.0, 0.19],
                ],
                [
                    'doc_id' => 'doc_filler',
                    'tenant_id' => 'tenant_alpha',
                    'text' => 'invoice',
                    'embedding' => [0.0, 1.0, 0.0, 0.0],
                ],
            ],
        ]);

        $res = $this->controller->execute($this->makeRequest('POST', $payload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-rrf-math',
        ]));

        self::assertSame(201, $res->getStatusCode());
        $result = json_decode((string) $res->getContent(), true)['data']['result'];
        self::assertSame('hybrid_bm25_int8_ann_rrf', $result['strategy']);
        self::assertSame(8, $result['vector_quantization_bits']);
        self::assertSame(60, $result['rrf_k']);

        $hitsById = [];
        foreach ($result['hits'] as $hit) {
            $hitsById[$hit['doc_id']] = $hit;
        }

        // Verify exact RRF formula: 1/(60 + lexical_rank) + 1/(60 + vector_rank)
        foreach ($hitsById as $hit) {
            $expectedRrf = round((1.0 / (60 + $hit['lexical_rank'])) + (1.0 / (60 + $hit['vector_rank'])), 6);
            self::assertSame($expectedRrf, $hit['rrf_score']);
        }

        // doc_vec_winner has exact cosine 1.0 with query_embedding after int8 quantization
        self::assertEqualsWithDelta(1.0, $hitsById['doc_vec_winner']['ann_cosine_score'], 0.001);
        self::assertSame(1, $hitsById['doc_vec_winner']['vector_rank']);
        self::assertSame(1, $hitsById['doc_lex_winner']['lexical_rank']);
        self::assertGreaterThan(0.0, $hitsById['doc_lex_winner']['bm25_score']);
        // doc_both_strong (lex=2, vec=2 -> 0.032258) beats single-signal winners (1/61 + 1/64 = 0.032018)
        self::assertSame('doc_both_strong', $result['hits'][0]['doc_id']);
    }

    public function test_rejects_embedding_dimension_mismatch_with_400(): void
    {
        $payload = $this->validPayload('tenant_alpha', [
            'query_embedding' => [0.5, 0.5, 0.5, 0.5],
            'documents' => [
                [
                    'doc_id' => 'doc_bad_dim',
                    'tenant_id' => 'tenant_alpha',
                    'text' => 'invoice tax audit',
                    'embedding' => [0.5, 0.5],
                ],
            ],
        ]);

        $res = $this->controller->execute($this->makeRequest('POST', $payload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-dim-mismatch',
        ]));

        self::assertSame(400, $res->getStatusCode());
        self::assertStringContainsString('EMBEDDING_DIMENSION_MISMATCH', (string) $res->getContent());
    }

    public function test_own07_strict_schema_validation_rejects_malformed_requests_with_400(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-schema-1',
        ];

        $badContract = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', ['contract' => 'contracts.unknown.v0']),
            $headers,
        ));
        self::assertSame(400, $badContract->getStatusCode());
        self::assertStringContainsString('INVALID_CONTRACT', (string) $badContract->getContent());

        $emptyQuery = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', ['query' => '   ']),
            array_merge($headers, ['Idempotency-Key' => 'idem-f14-schema-2']),
        ));
        self::assertSame(400, $emptyQuery->getStatusCode());
        self::assertStringContainsString('INVALID_QUERY', (string) $emptyQuery->getContent());

        $emptyDocs = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', ['documents' => []]),
            array_merge($headers, ['Idempotency-Key' => 'idem-f14-schema-3']),
        ));
        self::assertSame(400, $emptyDocs->getStatusCode());
        self::assertStringContainsString('INVALID_DOCUMENTS', (string) $emptyDocs->getContent());
    }

    public function test_ses2_degraded_fallback_skips_ann_pool_and_isolates_per_tenant(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload('tenant_alpha'), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-degraded-alpha',
        ]));
        self::assertSame(201, $alphaRes->getStatusCode());
        $alphaBody = json_decode((string) $alphaRes->getContent(), true);

        self::assertTrue($alphaBody['data']['degraded_fallback_used']);
        self::assertTrue($alphaBody['data']['result']['degraded_fallback_used']);
        self::assertSame('bm25_lexical_fallback', $alphaBody['data']['result']['strategy']);
        self::assertNull($alphaBody['data']['result']['vector_quantization_bits']);

        $firstHit = $alphaBody['data']['result']['hits'][0];
        self::assertNull($firstHit['vector_rank']);
        self::assertNull($firstHit['ann_cosine_score']);
        self::assertSame(round(1.0 / (60 + $firstHit['lexical_rank']), 6), $firstHit['rrf_score']);

        // Beta tenant remains healthy (strict per-tenant degradation isolation)
        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload('tenant_beta'), [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
            'Idempotency-Key' => 'idem-f14-healthy-beta',
        ]));
        self::assertSame(201, $betaRes->getStatusCode());
        $betaBody = json_decode((string) $betaRes->getContent(), true);
        self::assertFalse($betaBody['data']['degraded_fallback_used']);
        self::assertSame('hybrid_bm25_int8_ann_rrf', $betaBody['data']['result']['strategy']);
    }

    public function test_enforces_fail_closed_auth_rbac_idor_isolation_and_rate_limiting(): void
    {
        // Spoofed raw headers without Bearer token -> 401
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'x-tenant-id' => 'tenant_alpha',
            'x-actor-id' => 'spoofed_admin',
            'x-actor-roles' => 'admin,billing:write',
            'Idempotency-Key' => 'idem-f14-spoof',
        ]));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        // Read-only key cannot write -> 403
        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
            'Idempotency-Key' => 'idem-f14-ro',
        ]));
        self::assertSame(403, $forbidden->getStatusCode());

        // Cross-tenant IDOR: beta cannot view or delete alpha's checkpoint -> 404
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-idor-create',
        ]));
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
        ]), $recordId);
        self::assertSame(404, $idorShow->getStatusCode());

        $idorDelete = $this->controller->destroy($this->makeRequest('DELETE', [], [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
        ]), $recordId);
        self::assertSame(404, $idorDelete->getStatusCode());

        // Per-tenant rate limit -> 429
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightCtrl = new F14HybridSearchController(
            new InvoiseAuthGuard(),
            new F14HybridSearchService(new F14HybridSearchRepository(), $tightGuard),
        );

        $first = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-rl-1',
        ]));
        self::assertSame(201, $first->getStatusCode());

        $second = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f14-rl-2',
        ]));
        self::assertSame(429, $second->getStatusCode());
        self::assertStringContainsString('no-store', (string) $second->headers->get('Cache-Control'));
    }
}
