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

final class RecurringDunningSecurityTest extends TestCase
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

    public function testCrossTenantIdorBlockedWith403AndZeroVictimTenantLeak(): void
    {
        $victimTenant = 'tenant-victim-confidential-771';
        $attackerTenant = 'tenant-attacker-009';

        $createResponse = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-sec-1'),
            $this->validHeaders($victimTenant, 'idem-sec-victim-1', 'billing_admin')
        );
        $createResponse->assertStatus(201);
        $executionId = (string) ($createResponse->json('execution_id') ?? $createResponse->json('data.execution_id') ?? '');
        $this->assertNotSame('', $executionId);

        $attackerHeaders = $this->validHeaders($attackerTenant, null, 'billing_admin');

        // Cross-tenant show -> 403, zero leak
        $showRes = $this->getJson($this->resolveRoute('show', ['execution_id' => $executionId]), $attackerHeaders);
        $showRes->assertStatus(403);
        $this->assertStringNotContainsString($victimTenant, (string) $showRes->getContent());

        // Cross-tenant transition -> 403, zero leak
        $transitionRes = $this->postJson(
            $this->resolveRoute('transition', ['execution_id' => $executionId]),
            [
                'expected_version' => 1,
                'target_status' => 'CANCELLED',
                'reason' => 'idor_attempt',
            ],
            $attackerHeaders
        );
        $transitionRes->assertStatus(403);
        $this->assertStringNotContainsString($victimTenant, (string) $transitionRes->getContent());

        // Cross-tenant SSE stream -> 403, zero leak
        $streamRes = $this->get(
            $this->resolveRoute('stream', ['execution_id' => $executionId]),
            array_merge($attackerHeaders, ['Accept' => 'text/event-stream'])
        );
        $streamRes->assertStatus(403);
        $this->assertStringNotContainsString($victimTenant, (string) $streamRes->getContent());
    }

    public function testMissingAndInvalidHeadersReturn401Or422(): void
    {
        // Missing tenant header -> 401
        $noTenant = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-no-tenant'),
            [
                'Idempotency-Key' => 'idem-no-tenant',
                'X-Actor-Role' => 'billing_admin',
                'X-Zed-Token' => 'zed_token_valid_sec_01',
            ]
        );
        $noTenant->assertStatus(401);

        // Missing Idempotency-Key -> 422
        $noIdem = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-no-idem'),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Role' => 'billing_admin',
                'X-Zed-Token' => 'zed_token_valid_sec_01',
            ]
        );
        $noIdem->assertStatus(422);
    }

    public function testReadOnlyRoleBlockedOnExecuteAndTransitionWith403(): void
    {
        $readOnlyExecute = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-ro-1'),
            $this->validHeaders('tenant-alpha', 'idem-ro-exec-1', 'billing_viewer')
        );
        $readOnlyExecute->assertStatus(403);

        // Create as admin, then attempt transition as read-only viewer
        $created = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-ro-2'),
            $this->validHeaders('tenant-alpha', 'idem-ro-admin-1', 'billing_admin')
        );
        $created->assertStatus(201);
        $executionId = (string) ($created->json('execution_id') ?? $created->json('data.execution_id') ?? '');

        $readOnlyTransition = $this->postJson(
            $this->resolveRoute('transition', ['execution_id' => $executionId]),
            [
                'expected_version' => 1,
                'target_status' => 'DUNNING',
                'reason' => 'viewer_write_attempt',
            ],
            $this->validHeaders('tenant-alpha', null, 'billing_viewer')
        );
        $readOnlyTransition->assertStatus(403);
    }

    public function testMalformedZedTokenReturns422(): void
    {
        $malformedTokens = [
            "zed_token_valid_sec_01\n",
            'invalid token with spaces',
            'x',
        ];

        foreach ($malformedTokens as $index => $token) {
            $headers = $this->validHeaders('tenant-alpha', 'idem-bad-zed-' . $index, 'billing_admin');
            $headers['X-Zed-Token'] = $token;

            $res = $this->postJson(
                $this->resolveRoute('execute'),
                $this->sampleExecutePayload('sub-bad-zed-' . $index),
                $headers
            );
            $res->assertStatus(422);
        }
    }

    public function testOversizedAndCrlfHeadersReturn422(): void
    {
        $oversizedHeaders = $this->validHeaders('tenant-alpha', str_repeat('k', 512), 'billing_admin');
        $oversizedRes = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-oversized'),
            $oversizedHeaders
        );
        $oversizedRes->assertStatus(422);

        $crlfHeaders = $this->validHeaders('tenant-alpha', "idem-crlf\r\nInjected: yes", 'billing_admin');
        $crlfRes = $this->postJson(
            $this->resolveRoute('execute'),
            $this->sampleExecutePayload('sub-crlf'),
            $crlfHeaders
        );
        $crlfRes->assertStatus(422);
    }

    /**
     * @return array<string, mixed>
     */
    private function sampleExecutePayload(string $subscriptionId): array
    {
        return [
            'schema_version' => 'internal.core.v1',
            'subscription_id' => $subscriptionId,
            'node_id' => 'node-sec-1',
            'deltas' => [
                [
                    'delta_id' => 'd-' . $subscriptionId,
                    'node_id' => 'node-sec-1',
                    'lamport' => 1,
                    'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                    'subscription_id' => $subscriptionId,
                    'payload' => ['plan' => 'pro'],
                ],
            ],
            'metadata' => null,
        ];
    }

    /**
     * @return array<string, string>
     */
    private function validHeaders(string $tenantId, ?string $idempotencyKey, string $role): array
    {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $role,
            'X-Zed-Token' => 'zed_token_valid_sec_001',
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
