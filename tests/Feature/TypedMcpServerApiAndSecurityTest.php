<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\TypedMcpServerServiceProvider;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class TypedMcpServerApiAndSecurityTest extends TestCase
{
    private const BASE_PATH = '/api/v2/invoise_rj/typed-mcp-server-tool-schema-contract';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->app->register(TypedMcpServerServiceProvider::class);

        Schema::dropIfExists('invoise_rj_mcp_tool_invocations_f12');
        $migration = require base_path('database/migrations/2026_12_18_000012_create_invoise_rj_mcp_tool_invocations_f12_table.php');
        if (is_object($migration) && method_exists($migration, 'up')) {
            $migration->up();
        }
    }

    public function testHealthzReturnsOwn20ContractMetadata(): void
    {
        $response = $this->getJson(self::BASE_PATH . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature', 'R20-F12')
            ->assertJsonPath('contract', 'OWN-20')
            ->assertJsonPath('contract_version', 'contracts.mcp.gateway.v1');
    }

    public function testInvokeReturns201AndIdempotencyReplayReturns200AndMeetsSub8MsProxySla(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-acme',
            'X-Tenant-Scopes' => 'r20:f12:read,r20:f12:execute',
            'Idempotency-Key' => 'idem-read-001',
        ];
        $payload = [
            'tool_name' => 'invoice.read',
            'arguments' => [
                'invoice_id' => 'inv_2026_001',
                'include_line_items' => true,
            ],
        ];

        $first = $this->postJson(self::BASE_PATH . '/invoke', $payload, $headers);
        $first->assertStatus(201)
            ->assertJsonPath('status', 'EXECUTED')
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('contract', 'OWN-20')
            ->assertJsonPath('cloudevent.type', 'com.meridian.r20.typed_mcp_server_tool_schema_contract.v1')
            ->assertJsonPath('cloudevent.source', '/invoise-rj/r20-f12');

        $invocationId = (string) $first->json('id');
        $overheadMs = (float) $first->json('policy_proxy_overhead_ms');
        self::assertLessThan(8.0, $overheadMs);
        self::assertSame(64, strlen((string) $first->json('audit_checksum')));

        // Idempotent replay -> 200 with same ID
        $replay = $this->postJson(self::BASE_PATH . '/invoke', $payload, $headers);
        $replay->assertStatus(200)
            ->assertJsonPath('id', $invocationId)
            ->assertJsonPath('replayed', true);

        // Conflicting payload with same idempotency key -> 409
        $conflict = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.read',
            'arguments' => ['invoice_id' => 'inv_different'],
        ], $headers);
        $conflict->assertStatus(409)
            ->assertJsonPath('error.code', 'IDEMPOTENCY_KEY_CONFLICT');
    }

    public function testHitlApprovalFlowExecutesAndRejectsCleanly(): void
    {
        $execHeaders = [
            'X-Tenant-Id' => 'tenant-hitl',
            'X-Tenant-Scopes' => 'r20:f12:execute,r20:f12:read',
            'Idempotency-Key' => 'idem-void-001',
        ];

        $invoke = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.void',
            'arguments' => [
                'invoice_id' => 'inv_999',
                'reason' => 'Customer requested cancellation',
            ],
        ], $execHeaders);

        $invoke->assertStatus(201)
            ->assertJsonPath('status', 'PENDING_APPROVAL')
            ->assertJsonPath('requires_hitl', true);

        $id = (string) $invoke->json('id');
        $initialChecksum = (string) $invoke->json('audit_checksum');

        $approve = $this->postJson(self::BASE_PATH . '/' . $id . '/approve', [
            'decision' => 'approve',
            'approver_id' => 'fin-controller-01',
            'reason' => 'Verified with billing team',
        ], [
            'X-Tenant-Id' => 'tenant-hitl',
            'X-Tenant-Scopes' => 'r20:f12:approve',
        ]);

        $approve->assertStatus(200)
            ->assertJsonPath('status', 'EXECUTED')
            ->assertJsonPath('approval.decision', 'approve');

        self::assertNotSame($initialChecksum, (string) $approve->json('audit_checksum'));

        // Re-approving terminal invocation returns 409
        $doubleApprove = $this->postJson(self::BASE_PATH . '/' . $id . '/approve', [
            'decision' => 'reject',
            'approver_id' => 'fin-controller-01',
        ], [
            'X-Tenant-Id' => 'tenant-hitl',
            'X-Tenant-Scopes' => 'r20:f12:approve',
        ]);
        $doubleApprove->assertStatus(409)
            ->assertJsonPath('error.code', 'INVALID_STATE_TRANSITION');
    }

    public function testStrictSchemaRejectionReturns422(): void
    {
        $response = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.read',
            'arguments' => [
                'invoice_id' => 'inv_123',
                'unexpected_property' => 'forbidden',
            ],
        ], [
            'X-Tenant-Id' => 'tenant-schema',
            'X-Tenant-Scopes' => 'r20:f12:execute',
            'Idempotency-Key' => 'idem-schema-422',
        ]);

        $response->assertStatus(422)
            ->assertJsonPath('error.code', 'SCHEMA_VALIDATION_FAILED');
    }

    public function testGetByIdAndCrossTenantIdorDenial403(): void
    {
        $created = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.void',
            'arguments' => [
                'invoice_id' => 'inv_idor_1',
                'reason' => 'IDOR test',
            ],
        ], [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'r20:f12:execute',
            'Idempotency-Key' => 'idem-idor-001',
        ]);
        $created->assertStatus(201);
        $id = (string) $created->json('id');

        // Owning tenant can read with r20:f12:read
        $ownerGet = $this->getJson(self::BASE_PATH . '/' . $id, [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'r20:f12:read',
        ]);
        $ownerGet->assertStatus(200)
            ->assertJsonPath('id', $id)
            ->assertJsonPath('tenant_id', 'tenant-owner');

        // Different tenant GET -> 403 IDOR denial
        $attackerGet = $this->getJson(self::BASE_PATH . '/' . $id, [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'r20:f12:read',
        ]);
        $attackerGet->assertStatus(403)
            ->assertJsonPath('error.code', 'CROSS_TENANT_ACCESS_DENIED');

        // Different tenant APPROVE -> 403 IDOR denial
        $attackerApprove = $this->postJson(self::BASE_PATH . '/' . $id . '/approve', [
            'decision' => 'approve',
            'approver_id' => 'attacker-user',
        ], [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'r20:f12:approve',
        ]);
        $attackerApprove->assertStatus(403)
            ->assertJsonPath('error.code', 'CROSS_TENANT_ACCESS_DENIED');
    }

    public function testMissingOrInvalidTenantAndReadOnlyScopeEnforcement(): void
    {
        // Missing tenant header -> 400
        $missingTenant = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.read',
            'arguments' => ['invoice_id' => 'inv_1'],
        ], [
            'X-Tenant-Scopes' => 'r20:f12:execute',
            'Idempotency-Key' => 'idem-missing-tenant',
        ]);
        $missingTenant->assertStatus(400)
            ->assertJsonPath('error.code', 'INVALID_TENANT_ID');

        // Invalid tenant header -> 400
        $invalidTenant = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.read',
            'arguments' => ['invoice_id' => 'inv_1'],
        ], [
            'X-Tenant-Id' => 'bad tenant!!',
            'X-Tenant-Scopes' => 'r20:f12:execute',
            'Idempotency-Key' => 'idem-invalid-tenant',
        ]);
        $invalidTenant->assertStatus(400)
            ->assertJsonPath('error.code', 'INVALID_TENANT_ID');

        // Read-only scope on invoke -> 403
        $readOnlyInvoke = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.read',
            'arguments' => ['invoice_id' => 'inv_1'],
        ], [
            'X-Tenant-Id' => 'tenant-ro',
            'X-Tenant-Scopes' => 'r20:f12:read',
            'Idempotency-Key' => 'idem-ro-403',
        ]);
        $readOnlyInvoke->assertStatus(403)
            ->assertJsonPath('error.code', 'FORBIDDEN_SCOPE');
    }

    public function testDegradedFallbackExecutesDeterministicallyUnder500Ms(): void
    {
        $startNs = hrtime(true);

        $response = $this->postJson(self::BASE_PATH . '/invoke', [
            'tool_name' => 'invoice.read',
            'arguments' => ['invoice_id' => 'inv_fallback_1'],
            'simulate_degraded' => true,
        ], [
            'X-Tenant-Id' => 'tenant-degraded',
            'X-Tenant-Scopes' => 'r20:f12:execute',
            'Idempotency-Key' => 'idem-degraded-001',
        ]);

        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000;

        $response->assertStatus(201)
            ->assertJsonPath('status', 'DEGRADED_FALLBACK')
            ->assertJsonPath('degraded', true)
            ->assertJsonPath('execution_result.adapter_mode', 'degraded_fallback');

        self::assertLessThan(500.0, $elapsedMs);
        self::assertLessThan(500.0, (float) $response->json('degraded_fallback_ms'));
    }
}
