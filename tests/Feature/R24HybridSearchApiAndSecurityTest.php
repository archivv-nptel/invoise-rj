<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\R24HybridSearchServiceProvider;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use RuntimeException;
use Search\Meili\R24HybridLexicalVectorSearchAdapterAdapter;
use Search\Meili\R24HybridLexicalVectorSearchAdapterSchema;
use Search\Meili\R24HybridLexicalVectorSearchAdapterService;
use Tests\TestCase;

final class R24HybridSearchApiAndSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/r24-hybrid-lexical-vector-search-adapter';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->app->register(R24HybridSearchServiceProvider::class);

        /** @var Migration $migration */
        $migration = require base_path('database/migrations/2026_12_18_000014_create_invoise_rj_search_sync_checkpoints_f14_table.php');
        $migration->down();
        $migration->up();
    }

    public function testHealthzReturnsOkWithOwn07Metadata(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature', 'R20-F14')
            ->assertJsonPath('contract', R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_ID)
            ->assertJsonPath('schema', R24HybridLexicalVectorSearchAdapterSchema::CONTRACT_SCHEMA)
            ->assertJsonPath('p95_sla_ms', 45);
    }

    public function testQueryUnder45msIdempotencyReplayConflictAndGetById(): void
    {
        $payload = $this->samplePayload();
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f14:execute,r20:f14:read',
            'Idempotency-Key' => 'idem-f14-001',
        ];

        $created = $this->postJson(self::BASE_URI . '/query', $payload, $headers);
        $created->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('tenant_id', 'tenant-alpha')
            ->assertJsonPath('status', 'processed')
            ->assertJsonPath('result.ranking.mode', 'hybrid_rrf')
            ->assertJsonPath('result.ranking.within_sla', true)
            ->assertJsonPath('cloudevent.specversion', '1.0')
            ->assertJsonPath('cloudevent.type', R24HybridLexicalVectorSearchAdapterSchema::CLOUDEVENT_TYPE)
            ->assertJsonPath('cloudevent.source', R24HybridLexicalVectorSearchAdapterSchema::CLOUDEVENT_SOURCE);

        $p95LatencyMs = (float) $created->json('result.ranking.p95_latency_ms');
        self::assertLessThan(45.0, $p95LatencyMs);

        $recordId = (string) $created->json('id');
        self::assertNotSame('', $recordId);

        // Replay with identical Idempotency-Key + identical payload -> 200
        $replayed = $this->postJson(self::BASE_URI . '/query', $payload, $headers);
        $replayed->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('id', $recordId)
            ->assertJsonPath('audit_checksum', $created->json('audit_checksum'));

        // Conflict with identical Idempotency-Key + different payload -> 409
        $modifiedPayload = $payload;
        $modifiedPayload['query'] = 'different query string';
        $conflict = $this->postJson(self::BASE_URI . '/query', $modifiedPayload, $headers);
        $conflict->assertStatus(409);

        // Fetch by ID for owning tenant -> 200
        $fetched = $this->getJson(self::BASE_URI . '/' . $recordId, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f14:read',
        ]);
        $fetched->assertStatus(200)
            ->assertJsonPath('id', $recordId)
            ->assertJsonPath('tenant_id', 'tenant-alpha')
            ->assertJsonPath('audit_checksum', $created->json('audit_checksum'));
    }

    public function testHybridBm25AndVectorRrfFusionIsolatesTenantDocuments(): void
    {
        $payload = $this->samplePayload();
        $payload['documents'][] = [
            'id' => 'doc-foreign-secret',
            'tenant_id' => 'tenant-other',
            'title' => 'Overdue Enterprise Invoice',
            'text' => 'overdue enterprise invoice wire settlement confidential',
            'vector' => [1.0, 0.0, 0.0, 0.0],
        ];

        $response = $this->postJson(self::BASE_URI . '/query', $payload, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f14:execute',
            'Idempotency-Key' => 'idem-f14-fusion-001',
        ]);

        $response->assertStatus(201)
            ->assertJsonPath('result.ranking.mode', 'hybrid_rrf')
            ->assertJsonPath('result.ranking.isolated_excluded_count', 1)
            ->assertJsonPath('result.ranking.hits.0.id', 'inv-101');

        /** @var list<array<string, mixed>> $hits */
        $hits = $response->json('result.ranking.hits');
        foreach ($hits as $hit) {
            self::assertSame('tenant-alpha', $hit['tenant_id']);
            self::assertNotSame('doc-foreign-secret', $hit['id']);
        }
    }

    public function testCrossTenantIdorDeniedWith403(): void
    {
        $created = $this->postJson(self::BASE_URI . '/query', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'r20:f14:execute',
            'Idempotency-Key' => 'idem-f14-idor-001',
        ]);
        $created->assertStatus(201);
        $recordId = (string) $created->json('id');

        $idorAttempt = $this->getJson(self::BASE_URI . '/' . $recordId, [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'r20:f14:read',
        ]);
        $idorAttempt->assertStatus(403)
            ->assertJsonPath('error.code', 'R20_F14_FORBIDDEN');
    }

    public function testMissingAndInvalidTenantRejected(): void
    {
        $missingTenant = $this->postJson(self::BASE_URI . '/query', $this->samplePayload(), [
            'X-Tenant-Scopes' => 'r20:f14:execute',
            'Idempotency-Key' => 'idem-f14-missing-tenant',
        ]);
        $missingTenant->assertStatus(401);

        $invalidTenant = $this->postJson(self::BASE_URI . '/query', $this->samplePayload(), [
            'X-Tenant-Id' => '../invalid tenant!',
            'X-Tenant-Scopes' => 'r20:f14:execute',
            'Idempotency-Key' => 'idem-f14-invalid-tenant',
        ]);
        $invalidTenant->assertStatus(422);
    }

    public function testReadOnlyScopeCannotExecuteQuery(): void
    {
        $response = $this->postJson(self::BASE_URI . '/query', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-readonly',
            'X-Tenant-Scopes' => 'r20:f14:read',
            'Idempotency-Key' => 'idem-f14-readonly-001',
        ]);

        $response->assertStatus(403)
            ->assertJsonPath('error.code', 'R20_F14_FORBIDDEN');
    }

    public function testDegradedFallbackExecutesUnder500msWhenVectorBackendUnavailable(): void
    {
        $failingAdapter = new R24HybridLexicalVectorSearchAdapterAdapter(
            standaloneMode: false,
            vectorEndpoint: 'https://vector-search.example.com/v1/query',
            failureThreshold: 1,
            transport: static function (): array {
                throw new RuntimeException('simulated vector backend outage');
            }
        );

        $this->app->singleton(
            R24HybridLexicalVectorSearchAdapterAdapter::class,
            static fn (): R24HybridLexicalVectorSearchAdapterAdapter => $failingAdapter
        );
        $this->app->forgetInstance(R24HybridLexicalVectorSearchAdapterService::class);

        $startedNs = hrtime(true);
        $response = $this->postJson(self::BASE_URI . '/query', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-fallback',
            'X-Tenant-Scopes' => 'r20:f14:execute',
            'Idempotency-Key' => 'idem-f14-fallback-001',
        ]);
        $elapsedMs = (hrtime(true) - $startedNs) / 1_000_000.0;

        $response->assertStatus(201)
            ->assertJsonPath('status', 'degraded')
            ->assertJsonPath('result.degraded', true)
            ->assertJsonPath('result.backend.mode', 'degraded_lexical_only_fallback')
            ->assertJsonPath('result.ranking.mode', 'lexical_only_fallback')
            ->assertJsonPath('result.ranking.hits.0.id', 'inv-101');

        self::assertLessThan(500.0, $elapsedMs);
    }

    /**
     * @return array<string, mixed>
     */
    private function samplePayload(): array
    {
        return [
            'index_name' => 'invoices',
            'query' => 'overdue enterprise invoice wire settlement',
            'query_vector' => [0.95, 0.25, 0.05, 0.0],
            'top_k' => 5,
            'rrf_k' => 60,
            'documents' => [
                [
                    'id' => 'inv-101',
                    'title' => 'Enterprise Invoice #101',
                    'text' => 'overdue enterprise invoice awaiting wire settlement',
                    'vector' => [0.96, 0.22, 0.04, 0.0],
                ],
                [
                    'id' => 'inv-102',
                    'title' => 'Recurring Subscription #102',
                    'text' => 'monthly subscription paid via credit card',
                    'vector' => [0.10, 0.90, 0.30, 0.0],
                ],
                [
                    'id' => 'inv-103',
                    'title' => 'Enterprise Renewal #103',
                    'text' => 'enterprise annual renewal draft quote',
                    'vector' => [0.85, 0.35, 0.10, 0.0],
                ],
            ],
        ];
    }
}
