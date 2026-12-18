<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\R22AuthzedRebacServiceProvider;
use Auth\Rebac\AdaptiveTokenBucket;
use Auth\Rebac\R22AuthzedRebacTenantIsolationSchema;
use Auth\Rebac\SlidingWindowCircuitBreaker;
use Auth\Rebac\TransactionalOutbox;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class R22AuthzedRebacApiAndSecurityTest extends TestCase
{
    private const BASE_URL = '/api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
            'foreign_key_constraints' => true,
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->app->register(R22AuthzedRebacServiceProvider::class);

        Schema::dropIfExists('invoise_rj_reliability_incidents_f09');
        $migration = require base_path(
            'database/migrations/2026_12_18_000009_create_invoise_rj_reliability_incidents_f09_table.php',
        );
        if ($migration instanceof Migration) {
            $migration->up();
        }

        $this->app->make(AdaptiveTokenBucket::class)->reset();
        $this->app->make(SlidingWindowCircuitBreaker::class)->reset();
        $this->app->make(TransactionalOutbox::class)->clear();
    }

    public function testHealthzReturnsSlaAndContractMetadata(): void
    {
        $response = $this->getJson(self::BASE_URL . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature', 'R20-F09')
            ->assertJsonPath('contract', 'OWN-19')
            ->assertJsonPath('contract_package', 'contracts.auth.rebac.grpc.v1')
            ->assertJsonPath('sla.target_availability_pct', 99.95);
    }

    public function testCheckPermissionCreatesIncidentReplaysIdempotentlyAndRetrievesById(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-acme',
            'X-Tenant-Scopes' => 'rebac:check,rebac:write,rebac:read',
            'Idempotency-Key' => 'idem-check-001',
        ];

        $payload = [
            'subject' => 'tenant:tenant-acme/user:u-101',
            'relation' => 'viewer',
            'object' => 'tenant:tenant-acme/invoice:inv-900',
        ];

        $created = $this->postJson(self::BASE_URL . '/check', $payload, $headers);
        $created->assertStatus(201)
            ->assertJsonPath('idempotent_replay', false)
            ->assertJsonPath('tenant_id', 'tenant-acme')
            ->assertJsonPath('status', R22AuthzedRebacTenantIsolationSchema::STATE_EVALUATED)
            ->assertJsonPath('decision.allowed', true)
            ->assertJsonPath('cloudevent.type', R22AuthzedRebacTenantIsolationSchema::EVENT_TYPE)
            ->assertJsonPath('cloudevent.source', R22AuthzedRebacTenantIsolationSchema::EVENT_SOURCE);

        $incidentId = (string) $created->json('id');
        $checksum = (string) $created->json('audit_checksum');
        self::assertNotSame('', $incidentId);
        self::assertSame(64, strlen($checksum));

        // Idempotent replay with same key & payload returns 200 and identical ID/checksum.
        $replayed = $this->postJson(self::BASE_URL . '/check', $payload, $headers);
        $replayed->assertStatus(200)
            ->assertJsonPath('idempotent_replay', true)
            ->assertJsonPath('id', $incidentId)
            ->assertJsonPath('audit_checksum', $checksum);

        // Retrieving by ID as owning tenant succeeds.
        $fetched = $this->getJson(self::BASE_URL . '/' . $incidentId, [
            'X-Tenant-Id' => 'tenant-acme',
            'X-Tenant-Scopes' => 'rebac:read',
        ]);
        $fetched->assertStatus(200)
            ->assertJsonPath('id', $incidentId)
            ->assertJsonPath('tenant_id', 'tenant-acme')
            ->assertJsonPath('audit_checksum', $checksum);

        // Outbox replay marks pending CloudEvents as REPLAYED.
        $outbox = $this->postJson(self::BASE_URL . '/outbox/replay', ['limit' => 25], [
            'X-Tenant-Id' => 'tenant-acme',
            'X-Tenant-Scopes' => 'rebac:write',
        ]);
        $outbox->assertStatus(200)
            ->assertJsonPath('replayed_count', 1)
            ->assertJsonPath('status', R22AuthzedRebacTenantIsolationSchema::STATE_REPLAYED);
    }

    public function testCrossTenantIdorAndCrossTenantTupleAreDeniedWith403(): void
    {
        $created = $this->postJson(self::BASE_URL . '/check', [
            'subject' => 'tenant:tenant-owner/user:u-1',
            'relation' => 'viewer',
            'object' => 'tenant:tenant-owner/invoice:inv-1',
        ], [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'rebac:check',
            'Idempotency-Key' => 'idem-idor-001',
        ]);
        $created->assertStatus(201);
        $incidentId = (string) $created->json('id');

        // [SES-1] Cross-tenant IDOR on GET /{id} must return 403.
        $idor = $this->getJson(self::BASE_URL . '/' . $incidentId, [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'rebac:read',
        ]);
        $idor->assertStatus(403)
            ->assertJsonPath('error_code', 'TENANT_ISOLATION_VIOLATION');

        // [SES-1] Cross-tenant object in POST /check must return 403.
        $crossTuple = $this->postJson(self::BASE_URL . '/check', [
            'subject' => 'tenant:tenant-attacker/user:u-2',
            'relation' => 'viewer',
            'object' => 'tenant:tenant-owner/invoice:inv-1',
        ], [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'rebac:check',
            'Idempotency-Key' => 'idem-cross-002',
        ]);
        $crossTuple->assertStatus(403)
            ->assertJsonPath('error_code', 'TENANT_ISOLATION_VIOLATION');
    }

    public function testMissingOrInvalidTenantAndReadOnlyScopeAreRejected(): void
    {
        // Missing X-Tenant-Id => 422.
        $missingTenant = $this->postJson(self::BASE_URL . '/check', [
            'subject' => 'user:u-1',
            'relation' => 'viewer',
            'object' => 'invoice:inv-1',
        ], [
            'X-Tenant-Scopes' => 'rebac:check',
            'Idempotency-Key' => 'idem-missing-tenant',
        ]);
        $missingTenant->assertStatus(422)
            ->assertJsonPath('error_code', 'VALIDATION_ERROR');

        // Invalid X-Tenant-Id => 422.
        $invalidTenant = $this->postJson(self::BASE_URL . '/check', [
            'subject' => 'user:u-1',
            'relation' => 'viewer',
            'object' => 'invoice:inv-1',
        ], [
            'X-Tenant-Id' => '../invalid-tenant',
            'X-Tenant-Scopes' => 'rebac:check',
            'Idempotency-Key' => 'idem-invalid-tenant',
        ]);
        $invalidTenant->assertStatus(422)
            ->assertJsonPath('error_code', 'VALIDATION_ERROR');

        // Read-only scope on POST /check => 403.
        $readOnly = $this->postJson(self::BASE_URL . '/check', [
            'subject' => 'tenant:tenant-acme/user:u-1',
            'relation' => 'viewer',
            'object' => 'tenant:tenant-acme/invoice:inv-1',
        ], [
            'X-Tenant-Id' => 'tenant-acme',
            'X-Tenant-Scopes' => 'rebac:read',
            'Idempotency-Key' => 'idem-readonly-001',
        ]);
        $readOnly->assertStatus(403)
            ->assertJsonPath('error_code', 'FORBIDDEN');
    }

    public function testDegradedFallbackCompletesDeterministicallyUnder500Ms(): void
    {
        $response = $this->postJson(self::BASE_URL . '/check', [
            'subject' => 'tenant:tenant-acme/user:u-55',
            'relation' => 'viewer',
            'object' => 'tenant:tenant-acme/invoice:inv-55',
            'simulate_upstream_failure' => true,
        ], [
            'X-Tenant-Id' => 'tenant-acme',
            'X-Tenant-Scopes' => 'rebac:check',
            'Idempotency-Key' => 'idem-degraded-001',
        ]);

        $response->assertStatus(201)
            ->assertJsonPath('status', R22AuthzedRebacTenantIsolationSchema::STATE_DEGRADED_FALLBACK)
            ->assertJsonPath('degraded', true)
            ->assertJsonPath('decision.allowed', true);

        $latencyMs = $response->json('latency_ms');
        self::assertIsNumeric($latencyMs);
        self::assertLessThan(500.0, (float) $latencyMs);
    }
}
