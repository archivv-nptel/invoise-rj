<?php

declare(strict_types=1);

namespace Tests\Unit\Db\Storage;

use Db\Storage\ChecksumChain;
use Db\Storage\DomainException;
use Db\Storage\ObjectStoreBackupManifest;
use Db\Storage\PostgresObjectStorePartitioningBackupAdapter;
use Db\Storage\TenantAuthorizer;
use Db\Storage\TenantTimePartitionPlanner;
use PHPUnit\Framework\TestCase;

final class StoragePartitionBackupCoreTest extends TestCase
{
    public function test_deterministic_tenant_hash_and_monthly_partition_routing_meets_50m_row_sla(): void
    {
        $planner = new TenantTimePartitionPlanner(32);

        $first = $planner->plan(
            tenantId: 'tenant-acme-01',
            tableName: 'invoices',
            rangeStart: '2026-10',
            rangeEnd: '2026-12',
            bucketCount: 32,
            estimatedTotalRows: 50_000_000,
            hashAlgorithm: TenantTimePartitionPlanner::HASH_SHA256
        );
        $second = $planner->plan(
            tenantId: 'tenant-acme-01',
            tableName: 'invoices',
            rangeStart: '2026-10',
            rangeEnd: '2026-12',
            bucketCount: 32,
            estimatedTotalRows: 50_000_000,
            hashAlgorithm: TenantTimePartitionPlanner::HASH_SHA256
        );

        self::assertSame($first, $second);
        self::assertSame('hash_tenant_range_month', $first['strategy']);
        self::assertSame(['2026_10', '2026_11', '2026_12'], $first['months']);
        self::assertSame(3, $first['partition_count']);

        $bucketLabel = $first['tenant_routing']['bucket_label'];
        self::assertSame(sprintf('invoices_%s_2026_10', $bucketLabel), $first['partitions'][0]['partition_name']);
        self::assertSame(sprintf('invoices_%s_2026_12', $bucketLabel), $first['partitions'][2]['partition_name']);

        // Pruning plan: 32 buckets * 3 months = 96 total, 3 scanned, 93 pruned
        self::assertSame(96, $first['pruning_plan']['total_partitions_in_window']);
        self::assertSame(3, $first['pruning_plan']['scanned_partitions']);
        self::assertSame(93, $first['pruning_plan']['pruned_partitions']);
        self::assertTrue($first['pruning_plan']['partition_pruning_enabled']);

        // <90ms P95 SLA at 50M rows
        self::assertSame(50_000_000, $first['sla_verification']['estimated_total_rows']);
        self::assertTrue($first['sla_verification']['sla_met']);
        self::assertLessThan(90.0, $first['sla_verification']['estimated_p95_ms']);

        // CRC32 routing is also deterministic
        $crcA = $planner->computeTenantBucket('tenant-acme-01', 32, TenantTimePartitionPlanner::HASH_CRC32);
        $crcB = $planner->computeTenantBucket('tenant-acme-01', 32, TenantTimePartitionPlanner::HASH_CRC32);
        self::assertSame($crcA, $crcB);
        self::assertSame('crc32', $crcA['algorithm']);
        self::assertGreaterThanOrEqual(0, $crcA['bucket_index']);
        self::assertLessThan(32, $crcA['bucket_index']);
    }

    public function test_object_store_backup_manifest_chunk_verification_and_pitr_metadata(): void
    {
        $planner = new TenantTimePartitionPlanner(32);
        $plan = $planner->plan('tenant-backup-01', 'ledger_entries', '2026-11', '2026-12');

        $builder = new ObjectStoreBackupManifest(35);
        $samplePayload = 'postgres-zstd-chunk-payload-v1';
        $validHash = hash('sha256', $samplePayload);

        $manifest = $builder->buildManifest(
            planId: 'spb_unit_01',
            tenantId: 'tenant-backup-01',
            bucketUri: 's3://meridian-invoise-rj-backups/prod',
            partitions: $plan['partitions'],
            chunks: [
                [
                    'chunk_id' => 'chk_001',
                    'object_key' => 'tenants/tenant-backup-01/ledger_001.pgdump.zst',
                    'size_bytes' => 4_194_304,
                    'sha256' => $validHash,
                    'payload_sample' => $samplePayload,
                ],
            ],
            pitrRetentionDays: 45,
            pitrTargetTimestamp: '2026-12-18T08:00:00Z',
            storageClass: 'GLACIER_IR'
        );

        self::assertTrue($manifest['all_chunks_verified']);
        self::assertSame(45, $manifest['pitr']['retention_days']);
        self::assertSame('2026-12-18T08:00:00Z', $manifest['pitr']['recovery_target_time']);
        self::assertSame('GLACIER_IR', $manifest['storage_class']);

        $verification = $builder->verifyManifest($manifest);
        self::assertTrue($verification['valid']);
        self::assertSame(1, $verification['verified_chunks']);
        self::assertSame([], $verification['failed_chunks']);
        self::assertTrue($verification['manifest_checksum_valid']);

        // Tampering with chunk payload causes verification failure
        $tampered = $manifest;
        $tampered['chunks'][0]['payload_sample'] = 'corrupted-bytes';
        $tamperedResult = $builder->verifyManifest($tampered);
        self::assertFalse($tamperedResult['valid']);
        self::assertSame(['chk_001'], $tamperedResult['failed_chunks']);
    }

    public function test_checksum_chain_links_records_and_detects_tampering(): void
    {
        $payloadA = ['table_name' => 'invoices', 'buckets' => 32];
        $payloadB = ['table_name' => 'payments', 'buckets' => 32];

        $c1 = ChecksumChain::compute(null, 'tenant-a', 'spb_1', $payloadA);
        $c2 = ChecksumChain::compute($c1, 'tenant-a', 'spb_2', $payloadB);

        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $c1);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $c2);
        self::assertNotSame($c1, $c2);
        self::assertTrue(ChecksumChain::verify($c2, $c1, 'tenant-a', 'spb_2', $payloadB));
        self::assertFalse(ChecksumChain::verify($c2, $c1, 'tenant-a', 'spb_2', ['table_name' => 'tampered']));
    }

    public function test_tenant_authorizer_enforces_rbac_and_idor(): void
    {
        self::assertSame('tenant-alpha', TenantAuthorizer::validateTenantId('tenant-alpha'));

        $scopes = TenantAuthorizer::parseScopes('r20:f17:read, r20:f17:execute');
        self::assertSame([TenantAuthorizer::SCOPE_READ, TenantAuthorizer::SCOPE_EXECUTE], $scopes);
        TenantAuthorizer::assertScope($scopes, TenantAuthorizer::SCOPE_EXECUTE);
        TenantAuthorizer::assertTenantOwnership('tenant-alpha', 'tenant-alpha');

        $this->expectException(DomainException::class);
        TenantAuthorizer::assertTenantOwnership('tenant-beta', 'tenant-alpha');
    }

    public function test_adapter_blocks_ssrf_crlf_and_trips_circuit_breaker(): void
    {
        $adapter = new PostgresObjectStorePartitioningBackupAdapter([
            'standalone_mode' => true,
            'circuit_failure_threshold' => 2,
            'circuit_cooldown_seconds' => 30,
        ]);

        // SSRF private IP blocked
        try {
            $adapter->assertSafeEndpointUrl('https://169.254.169.254/latest/meta-data');
            self::fail('Expected SSRF DomainException for metadata IP.');
        } catch (DomainException $exception) {
            self::assertSame(403, $exception->getHttpStatus());
            self::assertSame('SSRF_PRIVATE_IP_BLOCKED', $exception->getErrorCode());
        }

        // CRLF header injection blocked
        try {
            $adapter->sanitizeHeaders(['X-Test' => "safe\r\nInjected: evil"]);
            self::fail('Expected CRLF DomainException.');
        } catch (DomainException $exception) {
            self::assertSame(403, $exception->getHttpStatus());
            self::assertSame('CRLF_INJECTION_BLOCKED', $exception->getErrorCode());
        }

        // Circuit breaker opens after 2 failures
        $now = time();
        $adapter->recordFailure($now);
        self::assertFalse($adapter->isCircuitOpen($now + 5));
        $adapter->recordFailure($now + 5);
        self::assertTrue($adapter->isCircuitOpen($now + 10));
        self::assertSame(PostgresObjectStorePartitioningBackupAdapter::CIRCUIT_OPEN, $adapter->getCircuitState());

        // Transitions to half-open after cooldown
        self::assertFalse($adapter->isCircuitOpen($now + 40));
        self::assertSame(PostgresObjectStorePartitioningBackupAdapter::CIRCUIT_HALF_OPEN, $adapter->getCircuitState());
    }
}
