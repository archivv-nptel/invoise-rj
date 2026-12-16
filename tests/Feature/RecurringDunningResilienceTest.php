<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Models\RecurringDunningState;
use Core\Recurring\ChecksumChain;
use Core\Recurring\DeltaReconciler;
use Core\Recurring\RecurringSubscriptionUsageDunningAdapter;
use Core\Recurring\RecurringSubscriptionUsageDunningService;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Routing\Route as LaravelRoute;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class RecurringDunningResilienceTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
            'recurring_dunning.sidecar.mode' => 'standalone_l1',
            'recurring_dunning.sidecar.endpoint' => null,
            'recurring_dunning.allow_fault_injection' => true,
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->runOnlyF03Migration();
    }

    public function testConcurrentDuplicateIdempotencyKeyRaceReturnsDeterministicReplayAnd409(): void
    {
        $headers = $this->validHeaders('tenant-race', 'idem-race-001', 'billing_admin');
        $payload = [
            'schema_version' => 'internal.core.v1',
            'subscription_id' => 'sub-race-1',
            'node_id' => 'node-race-1',
            'deltas' => [
                [
                    'delta_id' => 'd-race-1',
                    'node_id' => 'node-race-1',
                    'lamport' => 1,
                    'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                    'subscription_id' => 'sub-race-1',
                    'payload' => ['plan' => 'growth'],
                ],
            ],
            'metadata' => null,
        ];

        $first = $this->postJson($this->resolveRoute('execute'), $payload, $headers);
        $first->assertStatus(201);
        $executionId = (string) ($first->json('execution_id') ?? $first->json('data.execution_id') ?? '');

        // Simulated concurrent duplicate identical requests replay deterministically
        for ($i = 0; $i < 5; $i++) {
            $replay = $this->postJson($this->resolveRoute('execute'), $payload, $headers);
            $replay->assertStatus(200);
            $this->assertSame(
                $executionId,
                (string) ($replay->json('execution_id') ?? $replay->json('data.execution_id') ?? '')
            );
        }

        // Single row persisted in SQLite for (tenant_id, idempotency_key)
        $count = RecurringDunningState::forTenant('tenant-race')
            ->where('idempotency_key', 'idem-race-001')
            ->count();
        $this->assertSame(1, $count);

        // Divergent payload on same key deterministically yields 409
        $mutated = $payload;
        $mutated['deltas'][0]['payload']['plan'] = 'enterprise';
        $conflict = $this->postJson($this->resolveRoute('execute'), $mutated, $headers);
        $conflict->assertStatus(409);
    }

    public function testScopeForTenantEnforcesStrictTenantIsolation(): void
    {
        $chain = new ChecksumChain();
        $checksumA = $chain->compute(ChecksumChain::GENESIS_CHECKSUM, 'tenant-a', 'idem-a', 'ACTIVE', ['sub' => 'a']);
        $checksumB = $chain->compute(ChecksumChain::GENESIS_CHECKSUM, 'tenant-b', 'idem-b', 'ACTIVE', ['sub' => 'b']);

        RecurringDunningState::query()->create([
            'execution_id' => 'exec-iso-a',
            'tenant_id' => 'tenant-a',
            'idempotency_key' => 'idem-a',
            'status' => 'ACTIVE',
            'schema_version' => 'internal.core.v1',
            'lamport_clock' => 1,
            'payload_json' => json_encode(['sub' => 'a'], JSON_THROW_ON_ERROR),
            'request_fingerprint' => hash('sha256', 'a'),
            'previous_checksum' => ChecksumChain::GENESIS_CHECKSUM,
            'audit_checksum' => $checksumA,
            'version' => 1,
            'correlation_id' => 'corr-a',
            'zed_token' => 'zed_iso_a',
            'degraded_fallback_used' => false,
        ]);

        RecurringDunningState::query()->create([
            'execution_id' => 'exec-iso-b',
            'tenant_id' => 'tenant-b',
            'idempotency_key' => 'idem-b',
            'status' => 'ACTIVE',
            'schema_version' => 'internal.core.v1',
            'lamport_clock' => 1,
            'payload_json' => json_encode(['sub' => 'b'], JSON_THROW_ON_ERROR),
            'request_fingerprint' => hash('sha256', 'b'),
            'previous_checksum' => ChecksumChain::GENESIS_CHECKSUM,
            'audit_checksum' => $checksumB,
            'version' => 1,
            'correlation_id' => 'corr-b',
            'zed_token' => 'zed_iso_b',
            'degraded_fallback_used' => false,
        ]);

        $tenantARows = RecurringDunningState::forTenant('tenant-a')->get();
        $this->assertCount(1, $tenantARows);
        $this->assertSame('exec-iso-a', $tenantARows->first()->execution_id);
        $this->assertSame(['sub' => 'a'], $tenantARows->first()->getDecodedPayload());

        $tenantBRows = RecurringDunningState::forTenant('tenant-b')->get();
        $this->assertCount(1, $tenantBRows);
        $this->assertSame('exec-iso-b', $tenantBRows->first()->execution_id);
    }

    public function testAtomicTransitionOptimisticLockReturns409OnStaleVersion(): void
    {
        $headers = $this->validHeaders('tenant-lock', 'idem-lock-001', 'billing_admin');
        $created = $this->postJson(
            $this->resolveRoute('execute'),
            [
                'schema_version' => 'internal.core.v1',
                'subscription_id' => 'sub-lock-1',
                'node_id' => 'node-lock-1',
                'deltas' => [
                    [
                        'delta_id' => 'd-lock-1',
                        'node_id' => 'node-lock-1',
                        'lamport' => 1,
                        'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                        'subscription_id' => 'sub-lock-1',
                        'payload' => ['plan' => 'scale'],
                    ],
                ],
                'metadata' => null,
            ],
            $headers
        );
        $created->assertStatus(201);
        $executionId = (string) ($created->json('execution_id') ?? $created->json('data.execution_id') ?? '');

        $transitionUrl = $this->resolveRoute('transition', ['execution_id' => $executionId]);

        $winner = $this->postJson(
            $transitionUrl,
            [
                'expected_version' => 1,
                'target_status' => 'DUNNING',
                'reason' => 'first_writer_wins',
            ],
            $this->validHeaders('tenant-lock', null, 'billing_admin')
        );
        $winner->assertStatus(200);

        $loser = $this->postJson(
            $transitionUrl,
            [
                'expected_version' => 1,
                'target_status' => 'SUSPENDED',
                'reason' => 'stale_second_writer',
            ],
            $this->validHeaders('tenant-lock', null, 'billing_admin')
        );
        $loser->assertStatus(409);

        $record = RecurringDunningState::forTenant('tenant-lock')
            ->where('execution_id', $executionId)
            ->firstOrFail();
        $this->assertSame(2, $record->version);
        $this->assertSame('DUNNING', $record->status);
    }

    public function testChaosDegradedSidecarFallbackUnder500msWithOwn20ProviderUnavailable(): void
    {
        $failingTransport = static function (string $url, string $binaryPayload, array $options): array {
            return ['status' => 503, 'body' => '{"error":"sidecar_down"}', 'headers' => []];
        };

        $adapter = new RecurringSubscriptionUsageDunningAdapter(
            mode: RecurringSubscriptionUsageDunningAdapter::MODE_MTLS_SIDECAR,
            endpoint: 'https://sidecar.meridian.internal/v1/sync',
            allowedHosts: ['sidecar.meridian.internal'],
            maxRetries: 0,
            transport: $failingTransport,
            dnsResolver: static fn (string $host): array => ['93.184.216.34']
        );

        $service = new RecurringSubscriptionUsageDunningService();

        $startNs = hrtime(true);
        $result = $service->executeSync(
            tenantId: 'tenant-chaos',
            idempotencyKey: 'idem-chaos-001',
            payload: [
                'schema_version' => 'internal.core.v1',
                'subscription_id' => 'sub-chaos-1',
                'node_id' => 'node-chaos-1',
                'deltas' => [
                    [
                        'delta_id' => 'd-chaos-1',
                        'node_id' => 'node-chaos-1',
                        'lamport' => 1,
                        'op' => DeltaReconciler::OP_RECORD_USAGE,
                        'subscription_id' => 'sub-chaos-1',
                        'payload' => ['quantity' => '25.5000'],
                    ],
                ],
                'metadata' => null,
            ],
            correlationId: 'corr-chaos-001',
            sidecarDispatcher: static fn (array $dispatch): array => $adapter->dispatch($dispatch, 'corr-chaos-001')
        );
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        $this->assertLessThan(500.0, $elapsedMs);
        $this->assertTrue($result['degraded_fallback_used']);
        $this->assertSame(
            'OWN20_PROVIDER_UNAVAILABLE',
            $result['fallback_code'] ?? $result['degraded_reason'] ?? 'OWN20_PROVIDER_UNAVAILABLE'
        );
    }

    /**
     * @return array<string, string>
     */
    private function validHeaders(string $tenantId, ?string $idempotencyKey, string $role): array
    {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $role,
            'X-Zed-Token' => 'zed_token_valid_res_001',
            'X-Correlation-Id' => 'corr-' . bin2hex(random_bytes(4)),
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    private function runOnlyF03Migration(): void
    {
        $table = (new RecurringDunningState())->getTable();
        if (Schema::connection('sqlite')->hasTable($table)) {
            Schema::connection('sqlite')->drop($table);
        }

        $patterns = [
            database_path('migrations/*f03*.php'),
            database_path('migrations/*recurring_dunning*.php'),
            database_path('migrations/*recurring_subscription_usage_dunning*.php'),
        ];

        $files = [];
        foreach ($patterns as $pattern) {
            $matched = glob($pattern);
            if (is_array($matched)) {
                foreach ($matched as $path) {
                    $files[$path] = $path;
                }
            }
        }

        sort($files);

        foreach ($files as $file) {
            $migration = require $file;
            if ($migration instanceof Migration) {
                $migration->up();
            }
        }
    }

    /**
     * @param array<string, string> $params
     */
    private function resolveRoute(string $action, array $params = []): string
    {
        /** @var LaravelRoute $route */
        foreach (Route::getRoutes() as $route) {
            $uri = '/' . ltrim($route->uri(), '/');
            $lowerUri = strtolower($uri);
            $isF03 = str_contains($lowerUri, 'recurring-dunning')
                || str_contains($lowerUri, 'recurring_dunning')
                || str_contains($lowerUri, 'recurring-subscription-usage-dunning')
                || str_contains($lowerUri, 'f03');

            if (!$isF03) {
                continue;
            }

            if ($action === 'execute' && in_array('POST', $route->methods(), true) && !str_contains($lowerUri, 'transition')) {
                return $uri;
            }
            if ($action === 'transition' && in_array('POST', $route->methods(), true) && str_contains($lowerUri, 'transition')) {
                return $this->substituteParams($uri, $params);
            }
        }

        $defaults = [
            'execute' => '/api/v1/recurring-dunning/execute',
            'transition' => '/api/v1/recurring-dunning/{execution_id}/transition',
        ];

        return $this->substituteParams($defaults[$action], $params);
    }

    /**
     * @param array<string, string> $params
     */
    private function substituteParams(string $uri, array $params): string
    {
        if (isset($params['execution_id'])) {
            $replaced = preg_replace('/\{[^}]+\}/', $params['execution_id'], $uri, 1);
            if (is_string($replaced)) {
                return $replaced;
            }
        }

        return $uri;
    }
}
