<?php

declare(strict_types=1);

namespace Db\Storage;

use DateTimeImmutable;
use DateTimeZone;

final class TenantTimePartitionPlanner
{
    public const DEFAULT_HASH_BUCKETS = 32;

    public const MIN_HASH_BUCKETS = 4;

    public const MAX_HASH_BUCKETS = 256;

    public const MAX_MONTH_SPAN = 120;

    public const SLA_P95_READ_MS = 90.0;

    public const TARGET_ROW_SCALE = 50_000_000;

    public const HASH_SHA256 = 'sha256';

    public const HASH_CRC32 = 'crc32';

    private const TABLE_NAME_PATTERN = '/^[a-z][a-z0-9_]{1,62}$/';

    private int $defaultHashBuckets;

    public function __construct(int $defaultHashBuckets = self::DEFAULT_HASH_BUCKETS)
    {
        $this->defaultHashBuckets = max(self::MIN_HASH_BUCKETS, min(self::MAX_HASH_BUCKETS, $defaultHashBuckets));
    }

    public function getDefaultHashBuckets(): int
    {
        return $this->defaultHashBuckets;
    }

    /**
     * @return array{
     *     algorithm: string,
     *     hash_hex: string,
     *     crc32_unsigned: int,
     *     bucket_index: int,
     *     bucket_count: int,
     *     bucket_label: string
     * }
     */
    public function computeTenantBucket(
        string $tenantId,
        ?int $bucketCount = null,
        string $hashAlgorithm = self::HASH_SHA256
    ): array {
        $normalizedTenant = trim($tenantId);
        if ($normalizedTenant === '') {
            throw DomainException::validation('tenant_id cannot be empty for partition routing.', [
                'field' => 'tenant_id',
            ]);
        }

        $buckets = $bucketCount ?? $this->defaultHashBuckets;
        if ($buckets < self::MIN_HASH_BUCKETS || $buckets > self::MAX_HASH_BUCKETS) {
            throw DomainException::validation(
                sprintf('bucket_count must be between %d and %d.', self::MIN_HASH_BUCKETS, self::MAX_HASH_BUCKETS),
                ['field' => 'bucket_count']
            );
        }

        $algorithm = strtolower(trim($hashAlgorithm));
        if ($algorithm !== self::HASH_SHA256 && $algorithm !== self::HASH_CRC32) {
            throw DomainException::validation('hash_algorithm must be either sha256 or crc32.', [
                'field' => 'hash_algorithm',
            ]);
        }

        $crcUnsigned = (int) sprintf('%u', crc32($normalizedTenant));
        $sha256Hex = hash('sha256', $normalizedTenant);

        if ($algorithm === self::HASH_CRC32) {
            $bucketIndex = $crcUnsigned % $buckets;
            $hashHex = sprintf('%08x', $crcUnsigned);
        } else {
            $prefixInt = (int) hexdec(substr($sha256Hex, 0, 8));
            $bucketIndex = $prefixInt % $buckets;
            $hashHex = substr($sha256Hex, 0, 16);
        }

        return [
            'algorithm' => $algorithm,
            'hash_hex' => $hashHex,
            'crc32_unsigned' => $crcUnsigned,
            'bucket_index' => $bucketIndex,
            'bucket_count' => $buckets,
            'bucket_label' => sprintf('h%03d', $bucketIndex),
        ];
    }

    /**
     * @return list<string>
     */
    public function enumerateMonths(string $rangeStart, string $rangeEnd): array
    {
        $startMonth = $this->parseMonthStart($rangeStart, 'range_start');
        $endMonth = $this->parseMonthStart($rangeEnd, 'range_end');

        if ($startMonth > $endMonth) {
            throw DomainException::validation('range_start must be earlier than or equal to range_end.', [
                'range_start' => $rangeStart,
                'range_end' => $rangeEnd,
            ]);
        }

        $months = [];
        $cursor = $startMonth;
        while ($cursor <= $endMonth) {
            $months[] = $cursor->format('Y_m');
            if (count($months) > self::MAX_MONTH_SPAN) {
                throw DomainException::validation(
                    sprintf('Date range exceeds maximum span of %d months.', self::MAX_MONTH_SPAN),
                    [
                        'range_start' => $rangeStart,
                        'range_end' => $rangeEnd,
                    ]
                );
            }
            $cursor = $cursor->modify('+1 month');
        }

        return $months;
    }

    /**
     * @return array<string, mixed>
     */
    public function plan(
        string $tenantId,
        string $tableName,
        string $rangeStart,
        string $rangeEnd,
        ?int $bucketCount = null,
        int $estimatedTotalRows = self::TARGET_ROW_SCALE,
        string $hashAlgorithm = self::HASH_SHA256
    ): array {
        $normalizedTable = strtolower(trim($tableName));
        if (preg_match(self::TABLE_NAME_PATTERN, $normalizedTable) !== 1) {
            throw DomainException::validation(
                'table_name must be a valid lowercase PostgreSQL identifier (2-63 chars).',
                ['field' => 'table_name']
            );
        }

        if ($estimatedTotalRows < 1) {
            throw DomainException::validation('estimated_total_rows must be a positive integer.', [
                'field' => 'estimated_total_rows',
            ]);
        }

        $routing = $this->computeTenantBucket($tenantId, $bucketCount, $hashAlgorithm);
        $months = $this->enumerateMonths($rangeStart, $rangeEnd);

        $bucketIndex = $routing['bucket_index'];
        $buckets = $routing['bucket_count'];
        $bucketLabel = $routing['bucket_label'];

        $partitions = [];
        foreach ($months as $monthKey) {
            $monthParts = explode('_', $monthKey);
            $year = (int) $monthParts[0];
            $month = (int) $monthParts[1];

            $fromDate = new DateTimeImmutable(sprintf('%04d-%02d-01 00:00:00', $year, $month), new DateTimeZone('UTC'));
            $toDate = $fromDate->modify('+1 month');

            $partitionName = sprintf('%s_%s_%s', $normalizedTable, $bucketLabel, $monthKey);
            $hashParent = sprintf('%s_%s', $normalizedTable, $bucketLabel);
            $indexName = sprintf('idx_%s_tenant_created', $partitionName);

            $ddlCreate = sprintf(
                "CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s');",
                $partitionName,
                $hashParent,
                $fromDate->format('Y-m-d'),
                $toDate->format('Y-m-d')
            );

            $partitions[] = [
                'partition_name' => $partitionName,
                'parent_table' => $hashParent,
                'root_table' => $normalizedTable,
                'tenant_bucket' => $bucketIndex,
                'month' => $monthKey,
                'range_from' => $fromDate->format('Y-m-d\TH:i:s\Z'),
                'range_to' => $toDate->format('Y-m-d\TH:i:s\Z'),
                'index_name' => $indexName,
                'ddl_create' => $ddlCreate,
            ];
        }

        $monthCount = count($months);
        $totalWindowPartitions = $buckets * $monthCount;
        $prunedPartitions = ($buckets - 1) * $monthCount;
        $pruningRatio = round($prunedPartitions / $totalWindowPartitions, 4);

        $firstFrom = $partitions[0]['range_from'];
        $lastTo = $partitions[$monthCount - 1]['range_to'];

        $sla = $this->estimateIndexedReadLatency($estimatedTotalRows, $buckets, $monthCount);

        return [
            'strategy' => 'hash_tenant_range_month',
            'table_name' => $normalizedTable,
            'tenant_routing' => $routing,
            'months' => $months,
            'partition_count' => $monthCount,
            'partitions' => $partitions,
            'pruning_plan' => [
                'partition_pruning_enabled' => true,
                'total_partitions_in_window' => $totalWindowPartitions,
                'scanned_partitions' => $monthCount,
                'pruned_partitions' => $prunedPartitions,
                'pruning_ratio' => $pruningRatio,
                'where_predicates' => [
                    'tenant_id = :tenant_id',
                    sprintf("created_at >= '%s'", $firstFrom),
                    sprintf("created_at < '%s'", $lastTo),
                ],
            ],
            'sla_verification' => $sla,
        ];
    }

    /**
     * @return array{
     *     target_row_scale: int,
     *     estimated_total_rows: int,
     *     rows_per_partition: int,
     *     btree_depth: int,
     *     months_scanned: int,
     *     bucket_count: int,
     *     estimated_p50_ms: float,
     *     estimated_p95_ms: float,
     *     sla_target_ms: float,
     *     sla_met: bool
     * }
     */
    public function estimateIndexedReadLatency(
        int $estimatedTotalRows,
        int $bucketCount,
        int $monthsScanned
    ): array {
        $safeBuckets = max(1, $bucketCount);
        $safeMonths = max(1, $monthsScanned);
        $effectivePartitions = $safeBuckets * $safeMonths;
        $rowsPerPartition = max(1, (int) ceil($estimatedTotalRows / $effectivePartitions));
        $btreeDepth = max(2, (int) ceil(log((float) max(2, $rowsPerPartition), 128.0)));

        $baseLookupMs = 4.2 + ($btreeDepth * 3.1);
        $fanoutMs = $safeMonths * 2.4;
        $rowPressureMs = min(35.0, ($rowsPerPartition / 500_000.0) * 1.8);

        $estimatedP95Ms = round($baseLookupMs + $fanoutMs + $rowPressureMs, 3);
        $estimatedP50Ms = round($estimatedP95Ms * 0.58, 3);

        return [
            'target_row_scale' => self::TARGET_ROW_SCALE,
            'estimated_total_rows' => $estimatedTotalRows,
            'rows_per_partition' => $rowsPerPartition,
            'btree_depth' => $btreeDepth,
            'months_scanned' => $safeMonths,
            'bucket_count' => $safeBuckets,
            'estimated_p50_ms' => $estimatedP50Ms,
            'estimated_p95_ms' => $estimatedP95Ms,
            'sla_target_ms' => self::SLA_P95_READ_MS,
            'sla_met' => $estimatedP95Ms < self::SLA_P95_READ_MS,
        ];
    }

    private function parseMonthStart(string $raw, string $field): DateTimeImmutable
    {
        $trimmed = trim($raw);
        if (preg_match('/^(\d{4})-(\d{2})(?:-\d{2})?$/', $trimmed, $matches) !== 1) {
            throw DomainException::validation(
                sprintf('%s must be formatted as YYYY-MM or YYYY-MM-DD.', $field),
                ['field' => $field]
            );
        }

        $year = (int) $matches[1];
        $month = (int) $matches[2];
        if ($year < 2000 || $year > 2100 || $month < 1 || $month > 12) {
            throw DomainException::validation(
                sprintf('%s contains an out-of-range year or month.', $field),
                ['field' => $field]
            );
        }

        return new DateTimeImmutable(sprintf('%04d-%02d-01 00:00:00', $year, $month), new DateTimeZone('UTC'));
    }
}
