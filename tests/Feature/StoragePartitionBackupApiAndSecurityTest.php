<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\StoragePartitionBackupServiceProvider;
use Db\Storage\PostgresObjectStorePartitioningBackupSchema;
use Db\Storage\TenantAuthorizer;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class StoragePartitionBackupApiAndSecurityTest extends TestCase
{
    private const BASE_URL = '/api/v2/invoise_rj/postgres-object-store-partitioning-backup';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_18_000017_create_invoise_rj_storage_partition_catalog_f17_table.php');
        $migration->up();

        $this->app->register(StoragePartitionBackupServiceProvider::class);
    }

    public function test_healthz_returns_ok_with_core_unique_metadata(): void
    {
        $response = $this->getJson(self::BASE_URL . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature_id', 'R20-F17')
            ->assertJsonPath('contract.contract_id', PostgresObjectStorePartitioningBackupSchema::CONTRACT_ID)
            ->assertJsonPath('contract.contract_schema', PostgresObjectStorePartitioningBackupSchema::CONTRACT_SCHEMA)
            ->assertJsonPath('sla.indexed_read_p95_ms', 90)
            ->assertJsonPath('sla.target_row_scale', 50000000);
    }

    public function test_plan_partition_201_idempotency_replay_200_conflict_409_deterministic_routing_and_get_by_id(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ . ',' . TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-spb-plan-1001',
        ];

        $sampleChunk = 'pg-partition-chunk-2026-10';
        $payload = [
            'table_name' => 'invoices',
            'range_start' => '2026-10',
            'range_end' => '2026-12',
            'bucket_count' => 32,
            'hash_algorithm' => 'sha256',
            'estimated_total_rows' => 50_000_000,
            'bucket_uri' => 's3://meridian-invoise-rj-backups/r20-f17',
            'storage_class' => 'STANDARD_IA',
            'pitr_retention_days' => 35,
            'chunks' => [
                [
                    'chunk_id' => 'chk_001',
                    'object_key' => 'tenants/tenant-alpha/invoices_2026_10.pgdump.zst',
                    'size_bytes' => 8_388_608,
                    'sha256' => hash('sha256', $sampleChunk),
                    'payload_sample' => $sampleChunk,
                ],
            ],
        ];

        // 1. Initial plan -> 201
        $createResponse = $this->postJson(self::BASE_URL . '/partitions', $payload, $headers);
        $createResponse->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('degraded', false)
            ->assertJsonPath('plan.tenant_id', 'tenant-alpha')
            ->assertJsonPath('plan.status', 'planned')
            ->assertJsonPath('plan.cloudevent_valid', true)
            ->assertJsonPath('plan.cloudevent.specversion', '1.0')
            ->assertJsonPath('plan.cloudevent.type', PostgresObjectStorePartitioningBackupSchema::EVENT_TYPE)
            ->assertJsonPath('plan.cloudevent.source', PostgresObjectStorePartitioningBackupSchema::EVENT_SOURCE)
            ->assertJsonPath('plan.partition_plan.months', ['2026_10', '2026_11', '2026_12'])
            ->assertJsonPath('plan.partition_plan.sla_verification.sla_met', true)
            ->assertJsonPath('plan.manifest_verification.valid', true)
            ->assertJsonPath('plan.manifest_verification.verified_chunks', 1)
            ->assertJsonPath('plan.backup_manifest.pitr.retention_days', 35);

        $planId = (string) $createResponse->json('plan.id');
        $auditChecksum = (string) $createResponse->json('plan.audit_checksum');
        $bucketIndex = (int) $createResponse->json('plan.partition_plan.tenant_routing.bucket_index');
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $auditChecksum);
        self::assertLessThan(90.0, (float) $createResponse->json('plan.partition_plan.sla_verification.estimated_p95_ms'));

        // 2. Idempotent replay with same key + same payload -> 200
        $replayResponse = $this->postJson(self::BASE_URL . '/partitions', $payload, $headers);
        $replayResponse->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('plan.id', $planId)
            ->assertJsonPath('plan.audit_checksum', $auditChecksum);

        // 3. Idempotency conflict with same key + different payload -> 409
        $conflictPayload = $payload;
        $conflictPayload['pitr_retention_days'] = 90;
        $conflictResponse = $this->postJson(self::BASE_URL . '/partitions', $conflictPayload, $headers);
        $conflictResponse->assertStatus(409)
            ->assertJsonPath('error.code', 'IDEMPOTENCY_PAYLOAD_CONFLICT');

        // 4. Deterministic hash+time routing across distinct idempotency key for same tenant
        $secondResponse = $this->postJson(self::BASE_URL . '/partitions', $payload, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-spb-plan-1002',
        ]);
        $secondResponse->assertStatus(201)
            ->assertJsonPath('plan.partition_plan.tenant_routing.bucket_index', $bucketIndex)
            ->assertJsonPath('plan.previous_checksum', $auditChecksum);

        // 5. Get by ID as owning tenant with read scope -> 200
        $getResponse = $this->getJson(self::BASE_URL . '/' . $planId, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $getResponse->assertStatus(200)
            ->assertJsonPath('plan.id', $planId)
            ->assertJsonPath('plan.tenant_id', 'tenant-alpha')
            ->assertJsonPath('plan.manifest_verification.valid', true);
    }

    public function test_tampered_backup_manifest_chunk_checksum_is_rejected_with_422(): void
    {
        $response = $this->postJson(self::BASE_URL . '/partitions', [
            'table_name' => 'invoices',
            'range_start' => '2026-11',
            'range_end' => '2026-12',
            'chunks' => [
                [
                    'chunk_id' => 'chk_tampered',
                    'object_key' => 'tenants/tenant-alpha/invoices_tampered.pgdump.zst',
                    'size_bytes' => 1_048_576,
                    'sha256' => str_repeat('0', 64),
                    'payload_sample' => 'actual-chunk-content-does-not-match-zero-hash',
                ],
            ],
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-spb-tampered-2001',
        ]);

        $response->assertStatus(422)
            ->assertJsonPath('error.code', 'BACKUP_CHECKSUM_MISMATCH');
    }

    public function test_cross_tenant_idor_missing_or_invalid_tenant_and_read_only_scope_denied(): void
    {
        $create = $this->postJson(self::BASE_URL . '/partitions', [
            'table_name' => 'invoices',
            'range_start' => '2026-12',
            'range_end' => '2026-12',
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-spb-idor-3001',
        ]);
        $create->assertStatus(201);
        $planId = (string) $create->json('plan.id');

        // Cross-tenant IDOR attempt by tenant-beta -> 403
        $idorResponse = $this->getJson(self::BASE_URL . '/' . $planId, [
            'X-Tenant-Id' => 'tenant-beta',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $idorResponse->assertStatus(403)
            ->assertJsonPath('error.code', 'CROSS_TENANT_IDOR_DENIED');

        // Missing X-Tenant-Id -> 401
        $missingTenant = $this->getJson(self::BASE_URL . '/' . $planId, [
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $missingTenant->assertStatus(401)
            ->assertJsonPath('error.code', 'TENANT_REQUIRED');

        // Invalid X-Tenant-Id -> 403
        $invalidTenant = $this->getJson(self::BASE_URL . '/' . $planId, [
            'X-Tenant-Id' => '../invalid tenant!!',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $invalidTenant->assertStatus(403)
            ->assertJsonPath('error.code', 'INVALID_TENANT_ID');

        // Read-only scope trying to plan partitions -> 403
        $readOnlyPlan = $this->postJson(self::BASE_URL . '/partitions', [
            'table_name' => 'invoices',
            'range_start' => '2026-12',
            'range_end' => '2026-12',
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
            'Idempotency-Key' => 'idem-spb-readonly-3002',
        ]);
        $readOnlyPlan->assertStatus(403)
            ->assertJsonPath('error.code', 'INSUFFICIENT_SCOPE');
    }

    public function test_degraded_fallback_completes_under_500ms(): void
    {
        $startedAt = hrtime(true);
        $response = $this->postJson(self::BASE_URL . '/partitions', [
            'table_name' => 'payments',
            'range_start' => '2026-10',
            'range_end' => '2026-12',
            'force_degraded' => true,
        ], [
            'X-Tenant-Id' => 'tenant-gamma',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-spb-degraded-4001',
        ]);
        $wallMs = (hrtime(true) - $startedAt) / 1_000_000;

        $response->assertStatus(201)
            ->assertJsonPath('degraded', true)
            ->assertJsonPath('fallback_mode', 'local_catalog_deferred_sync')
            ->assertJsonPath('degraded_sla_met', true)
            ->assertJsonPath('plan.status', 'degraded_local_plan');

        self::assertLessThan(500.0, (float) $response->json('latency_ms'));
        self::assertLessThan(500.0, $wallMs);
    }
}
