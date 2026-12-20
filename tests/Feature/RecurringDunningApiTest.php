<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Models\RecurringDunningState;
use Core\Recurring\DeltaReconciler;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Routing\Route as LaravelRoute;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class RecurringDunningApiTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
            'recurring_dunning.sidecar.mode' => 'standalone_l1',
            'recurring_dunning.sidecar.endpoint' => null,
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->runOnlyF03Migration();
    }

    public function testFullHttpLifecycleExecuteReplayConflictShowTransitionSseAndHealthz(): void
    {
        $headers = $this->validHeaders('tenant-alpha', 'idem-api-001', 'billing_admin');

        $payload = [
            'schema_version' => 'internal.core.v1',
            'subscription_id' => 'sub-api-100',
            'node_id' => 'node-api-1',
            'deltas' => [
                [
                    'delta_id' => 'd-api-1',
                    'node_id' => 'node-api-1',
                    'lamport' => 1,
                    'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                    'subscription_id' => 'sub-api-100',
                    'payload' => [
                        'plan' => 'enterprise',
                        'included_units' => '100.0000',
                        'overage_unit_price' => '0.2500',
                    ],
                ],
                [
                    'delta_id' => 'd-api-2',
                    'node_id' => 'node-api-1',
                    'lamport' => 2,
                    'op' => DeltaReconciler::OP_RECORD_USAGE,
                    'subscription_id' => 'sub-api-100',
                    'payload' => [
                        'metric' => 'api_calls',
                        'quantity' => '140.0000',
                    ],
                ],
            ],
            'metadata' => null,
        ];

        // 201 Execute (metadata: null accepted)
        $createResponse = $this->postJson($this->resolveRoute('execute'), $payload, $headers);
        $createResponse->assertStatus(201);
        $createdData = $createResponse->json();
        $executionId = (string) ($createdData['execution_id'] ?? $createdData['data']['execution_id'] ?? '');
        $this->assertNotSame('', $executionId);

        // 200 Idempotent replay with same Idempotency-Key and identical payload
        $replayResponse = $this->postJson($this->resolveRoute('execute'), $payload, $headers);
        $replayResponse->assertStatus(200);
        $replayData = $replayResponse->json();
        $this->assertSame(
            $executionId,
            (string) ($replayData['execution_id'] ?? $replayData['data']['execution_id'] ?? '')
        );

        // 409 Conflict with same Idempotency-Key and mutated payload
        $conflictingPayload = $payload;
        $conflictingPayload['deltas'][0]['payload']['plan'] = 'starter';
        $conflictResponse = $this->postJson($this->resolveRoute('execute'), $conflictingPayload, $headers);
        $conflictResponse->assertStatus(409);

        // 200 Show + ?since_clock=0 delta catch-up
        $showResponse = $this->getJson(
            $this->resolveRoute('show', ['execution_id' => $executionId]) . '?since_clock=0',
            $this->validHeaders('tenant-alpha', null, 'billing_admin')
        );
        $showResponse->assertStatus(200);
        $showJson = $showResponse->json();
        $this->assertSame(
            $executionId,
            (string) ($showJson['execution_id'] ?? $showJson['data']['execution_id'] ?? '')
        );

        // 200 Transition with matching expected_version
        $transitionUrl = $this->resolveRoute('transition', ['execution_id' => $executionId]);
        $transitionResponse = $this->postJson(
            $transitionUrl,
            [
                'expected_version' => 1,
                'target_status' => 'DUNNING',
                'reason' => 'soft_decline_retry_1',
                'metadata' => null,
            ],
            $this->validHeaders('tenant-alpha', null, 'billing_admin')
        );
        $transitionResponse->assertStatus(200);

        // 409 Stale expected_version
        $staleTransitionResponse = $this->postJson(
            $transitionUrl,
            [
                'expected_version' => 1,
                'target_status' => 'SUSPENDED',
                'reason' => 'stale_attempt',
            ],
            $this->validHeaders('tenant-alpha', null, 'billing_admin')
        );
        $staleTransitionResponse->assertStatus(409);

        // 200 SSE stream with com.meridian.r20.recurring_subscription_usage_dunning.v1
        $streamResponse = $this->get(
            $this->resolveRoute('stream', ['execution_id' => $executionId]) . '?since_clock=0',
            array_merge(
                $this->validHeaders('tenant-alpha', null, 'billing_admin'),
                ['Accept' => 'text/event-stream']
            )
        );
        $streamResponse->assertStatus(200);
        $streamContent = method_exists($streamResponse, 'streamedContent')
            ? $streamResponse->streamedContent()
            : (string) $streamResponse->getContent();
        $this->assertStringContainsString(
            'com.meridian.r20.recurring_subscription_usage_dunning.v1',
            $streamContent
        );

        // 200 /healthz
        $healthzResponse = $this->getJson($this->resolveRoute('healthz'));
        $healthzResponse->assertStatus(200);
    }

    public function testInvalidSchemaVersionReturns422(): void
    {
        $headers = $this->validHeaders('tenant-alpha', 'idem-invalid-schema-001', 'billing_admin');

        $response = $this->postJson(
            $this->resolveRoute('execute'),
            [
                'schema_version' => '99.0',
                'subscription_id' => 'sub-bad-schema',
                'node_id' => 'node-1',
                'deltas' => [],
                'metadata' => null,
            ],
            $headers
        );

        $response->assertStatus(422);
    }

    /**
     * @return array<string, string>
     */
    private function validHeaders(string $tenantId, ?string $idempotencyKey, string $role): array
    {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $role,
            'X-Zed-Token' => 'zed_token_valid_f03_001',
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

            if ($action === 'healthz' && str_ends_with($lowerUri, '/healthz')) {
                return $uri;
            }
            if ($action === 'execute' && in_array('POST', $route->methods(), true) && !str_contains($lowerUri, 'transition')) {
                return $uri;
            }
            if ($action === 'transition' && in_array('POST', $route->methods(), true) && str_contains($lowerUri, 'transition')) {
                return $this->substituteParams($uri, $params);
            }
            if ($action === 'stream' && in_array('GET', $route->methods(), true) && str_contains($lowerUri, 'stream')) {
                return $this->substituteParams($uri, $params);
            }
            if (
                $action === 'show'
                && in_array('GET', $route->methods(), true)
                && !str_contains($lowerUri, 'stream')
                && !str_contains($lowerUri, 'healthz')
                && str_contains($uri, '{')
            ) {
                return $this->substituteParams($uri, $params);
            }
        }

        $defaults = [
            'execute' => '/api/v1/recurring-dunning/execute',
            'show' => '/api/v1/recurring-dunning/{execution_id}',
            'transition' => '/api/v1/recurring-dunning/{execution_id}/transition',
            'stream' => '/api/v1/recurring-dunning/{execution_id}/stream',
            'healthz' => '/api/v1/recurring-dunning/healthz',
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
