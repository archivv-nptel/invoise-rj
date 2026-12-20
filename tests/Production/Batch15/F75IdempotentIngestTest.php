<?php

declare(strict_types=1);

namespace Tests\Production\Batch15;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Controllers\F75IdempotentIngestController;
use App\Production\Batch15\Repositories\F75IdempotentIngestRepository;
use App\Production\Batch15\Services\F75IdempotentIngestService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use PHPUnit\Framework\TestCase;

final class F75IdempotentIngestTest extends TestCase
{
    private const SIGNING_SECRET = 'batch15-test-signing-secret-0123456789abcdef';

    private Capsule $capsule;
    private F75IdempotentIngestController $controller;
    private TenantResilienceGuard $resilience;
    private string $tokenA = 'inv_live_f75_tenant_a_key_0001';
    private string $tokenB = 'inv_live_f75_tenant_b_key_0002';
    private string $viewerToken = 'inv_live_f75_viewer_key_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('s', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $app = new Application();
        $app->instance('db', $this->capsule->getDatabaseManager());
        $app->instance('db.schema', $this->capsule->schema());
        Facade::setFacadeApplication($app);
        Facade::clearResolvedInstances();

        $apiKeysMigration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000001_create_invoise_api_keys_table.php';
        $apiKeysMigration->up();
        $batch1Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_000101_create_prod_batch1_tables.php';
        $batch1Migration->up();
        $batch15Migration = require dirname(__DIR__, 3) . '/database/migrations/2026_12_18_001501_create_prod_batch15_tables.php';
        $batch15Migration->up();

        InvoiseApiKey::query()->create([
            'id' => 'key_f75_a',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-alpha',
            'key_name' => 'Alpha Writer',
            'token_hash' => hash('sha256', $this->tokenA),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f75_b',
            'tenant_id' => 'tenant-beta',
            'actor_id' => 'actor-beta',
            'key_name' => 'Beta Writer',
            'token_hash' => hash('sha256', $this->tokenB),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f75_viewer',
            'tenant_id' => 'tenant-alpha',
            'actor_id' => 'actor-viewer',
            'key_name' => 'Alpha Viewer',
            'token_hash' => hash('sha256', $this->viewerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F75IdempotentIngestService(new F75IdempotentIngestRepository(), $this->resilience);
        $this->controller = new F75IdempotentIngestController(new InvoiseAuthGuard(), $service);
    }

    protected function tearDown(): void
    {
        putenv('INVOISE_SIGNING_SECRET');
        putenv('INVOISE_ENCRYPTION_KEY');
        Facade::clearResolvedInstances();
        parent::tearDown();
    }

    private function signBatch(string $tenantId, string $batchId, int $eventCount): string
    {
        return hash_hmac('sha256', $tenantId . '|' . $batchId . '|' . $eventCount, self::SIGNING_SECRET);
    }

    /**
     * @param  list<array<string, mixed>>|null  $events
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(string $tenantId = 'tenant-alpha', string $batchId = 'batch_2026_01', ?array $events = null, array $overrides = []): array
    {
        $resolvedEvents = $events ?? [
            ['event_id' => 'evt_1', 'customer_id' => 'cus_a', 'metric_name' => 'api_calls', 'quantity' => 100],
            ['event_id' => 'evt_2', 'customer_id' => 'cus_a', 'metric_name' => 'api_calls', 'quantity' => 50],
            ['event_id' => 'evt_1', 'customer_id' => 'cus_a', 'metric_name' => 'api_calls', 'quantity' => 100],
        ];

        return array_merge([
            'contract_version' => 'internal.core.v1',
            'batch_id' => $batchId,
            'hmac_signature' => $this->signBatch($tenantId, $batchId, count($resolvedEvents)),
            'events' => $resolvedEvents,
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, string $uri, array $body = [], array $headers = []): Request
    {
        $request = Request::create($uri, $method, $body);
        foreach ($headers as $k => $v) {
            $request->headers->set($k, $v);
        }

        return $request;
    }

    public function test_execute_verifies_hmac_deduplicates_events_and_assigns_standard_partitions(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f75-001',
        ];
        $res = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/idempotent-ingest', $this->validPayload(), $headers));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertFalse($body['replayed']);
        $this->assertSame('ingested_to_clickhouse_pipeline', $body['data']['status']);
        $this->assertSame(3, $body['data']['result']['received_count']);
        $this->assertSame(2, $body['data']['result']['accepted_count']);
        $this->assertSame(1, $body['data']['result']['deduplicated_count']);
        $this->assertSame(150, $body['data']['result']['total_quantity']);
        $this->assertFalse($body['data']['result']['burst_partition_scaled']);
        $this->assertSame(8, $body['data']['result']['assigned_partitions']);
        $this->assertSame(64, strlen((string) $body['data']['result']['clickhouse_batch_sha256']));
    }

    public function test_execute_auto_scales_partitions_for_burst_batch_of_50_or_more_events(): void
    {
        $burstEvents = [];
        for ($i = 1; $i <= 50; $i++) {
            $burstEvents[] = [
                'event_id' => 'evt_burst_' . $i,
                'customer_id' => 'cus_burst',
                'metric_name' => 'tokens_used',
                'quantity' => 10,
            ];
        }

        $res = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/idempotent-ingest',
            $this->validPayload('tenant-alpha', 'batch_burst_50', $burstEvents),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f75-burst',
            ],
        ));
        $this->assertSame(201, $res->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $res->getContent(), true);
        $this->assertTrue($body['data']['result']['burst_partition_scaled']);
        $this->assertSame(32, $body['data']['result']['assigned_partitions']);
        $this->assertSame(50, $body['data']['result']['accepted_count']);
        $this->assertSame(0, $body['data']['result']['deduplicated_count']);
        $this->assertSame(500, $body['data']['result']['total_quantity']);
    }

    public function test_execute_idempotent_replay_returns_200_with_same_record_id(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->tokenA,
            'Idempotency-Key' => 'idem-f75-replay',
        ];
        $res1 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/idempotent-ingest', $this->validPayload(), $headers));
        $this->assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/idempotent-ingest', $this->validPayload(), $headers));
        $this->assertSame(200, $res2->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true);

        $this->assertTrue($body2['replayed']);
        $this->assertSame($body1['data']['id'], $body2['data']['id']);
    }

    public function test_rejects_invalid_hmac_signature_and_invalid_events_with_400(): void
    {
        $badHmac = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/idempotent-ingest',
            $this->validPayload(overrides: ['hmac_signature' => str_repeat('a', 64)]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f75-bad-hmac',
            ],
        ));
        $this->assertSame(400, $badHmac->getStatusCode());
        $this->assertStringContainsString('INVALID_INGEST_HMAC_SIGNATURE', (string) $badHmac->getContent());

        $emptyEvents = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/idempotent-ingest',
            $this->validPayload(events: [], overrides: ['hmac_signature' => $this->signBatch('tenant-alpha', 'batch_2026_01', 0)]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f75-empty-events',
            ],
        ));
        $this->assertSame(400, $emptyEvents->getStatusCode());
        $this->assertStringContainsString('INVALID_INGEST_INPUT', (string) $emptyEvents->getContent());

        $badQty = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/idempotent-ingest',
            $this->validPayload(events: [
                ['event_id' => 'evt_bad', 'customer_id' => 'cus_a', 'metric_name' => 'api_calls', 'quantity' => 0],
            ]),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f75-bad-qty',
            ],
        ));
        $this->assertSame(400, $badQty->getStatusCode());
        $this->assertStringContainsString('INVALID_INGEST_INPUT', (string) $badQty->getContent());
    }

    public function test_optimistic_locking_cross_tenant_idor_and_delete_preserves_quota_ledger(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/idempotent-ingest',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f75-crud',
            ],
        ));
        $this->assertSame(201, $createRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createRes->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/idempotent-ingest/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenB,
        ]), $id);
        $this->assertSame(404, $idorRes->getStatusCode());

        $staleRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/idempotent-ingest/' . $id,
            $this->validPayload(overrides: ['expected_version' => 9]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(409, $staleRes->getStatusCode());

        $updRes = $this->controller->update($this->makeRequest(
            'PUT',
            '/api/v2/invoise_rj/idempotent-ingest/' . $id,
            $this->validPayload(events: [
                ['event_id' => 'evt_u1', 'customer_id' => 'cus_a', 'metric_name' => 'api_calls', 'quantity' => 225],
            ], overrides: ['expected_version' => 1]),
            ['Authorization' => 'Bearer ' . $this->tokenA],
        ), $id);
        $this->assertSame(200, $updRes->getStatusCode());
        /** @var array<string, mixed> $updated */
        $updated = json_decode((string) $updRes->getContent(), true);
        $this->assertSame(2, $updated['data']['version']);
        $this->assertSame(225, $updated['data']['result']['total_quantity']);

        $ledgerBefore = $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count();
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', '/api/v2/invoise_rj/idempotent-ingest/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $deleted */
        $deleted = json_decode((string) $delRes->getContent(), true);
        $this->assertFalse($deleted['data']['quota_refunded']);
        $this->assertSame($ledgerBefore, $this->capsule->table('invoise_rj_usage_quota_ledger')->where('tenant_id', 'tenant-alpha')->count());

        $afterDel = $this->controller->show($this->makeRequest('GET', '/api/v2/invoise_rj/idempotent-ingest/' . $id, [], [
            'Authorization' => 'Bearer ' . $this->tokenA,
        ]), $id);
        $this->assertSame(404, $afterDel->getStatusCode());
    }

    public function test_degraded_fallback_queues_to_local_spool(): void
    {
        $this->resilience->setTenantDegraded('tenant-alpha', true);
        $degRes = $this->controller->execute($this->makeRequest(
            'POST',
            '/api/v2/invoise_rj/idempotent-ingest',
            $this->validPayload(),
            [
                'Authorization' => 'Bearer ' . $this->tokenA,
                'Idempotency-Key' => 'idem-f75-degraded',
            ],
        ));
        $this->assertSame(201, $degRes->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $degRes->getContent(), true);
        $this->assertTrue($body['data']['degraded_fallback_used']);
        $this->assertSame('degraded_local_spool_queued', $body['data']['status']);
        $this->assertTrue($body['data']['result']['local_spool_queued']);
        $this->assertSame(2, $body['data']['result']['accepted_count']);
        $this->assertSame(1, $body['data']['result']['deduplicated_count']);
    }

    public function test_auth_guard_fails_closed_with_401_and_403(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/idempotent-ingest', $this->validPayload(), [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'admin',
        ]));
        $this->assertSame(401, $unauth->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', '/api/v2/invoise_rj/idempotent-ingest', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->viewerToken,
        ]));
        $this->assertSame(403, $forbidden->getStatusCode());
        $this->assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));
    }
}
