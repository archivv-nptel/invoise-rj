<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

use JsonException;

final class CostBasedQueryPlanner
{
    public const HARD_MEMORY_CEILING_BYTES = 536870912;

    /** @var array<string, list<string>> */
    private const SOURCE_PREDICATE_MAP = [
        'quotes' => [
            'tenant_id',
            'status',
            'quote_id',
            'currency',
            'min_amount',
            'max_amount',
            'date_from',
            'date_to',
            'query_text',
        ],
        'r33_signatures' => [
            'tenant_id',
            'quote_id',
            'signature_status',
            'date_from',
            'date_to',
            'query_text',
        ],
        'invoices' => [
            'tenant_id',
            'status',
            'quote_id',
            'currency',
            'min_amount',
            'max_amount',
            'date_from',
            'date_to',
            'query_text',
        ],
    ];

    /** @var array<string, float> */
    private const PREDICATE_SELECTIVITY = [
        'quote_id' => 0.0001,
        'tenant_id' => 0.05,
        'query_text' => 0.15,
        'status' => 0.25,
        'signature_status' => 0.30,
        'currency' => 0.35,
        'date_from' => 0.35,
        'date_to' => 0.35,
        'min_amount' => 0.40,
        'max_amount' => 0.40,
    ];

    /** @var array<string, array{rows: int, avg_row_bytes: int}> */
    private const DEFAULT_SOURCE_STATS = [
        'quotes' => ['rows' => 100000, 'avg_row_bytes' => 1024],
        'r33_signatures' => ['rows' => 100000, 'avg_row_bytes' => 768],
        'invoices' => ['rows' => 100000, 'avg_row_bytes' => 1024],
    ];

    private int $memoryCeilingBytes;
    private bool $spillToDiskEnabled;

    public function __construct(
        int $memoryCeilingBytes = self::HARD_MEMORY_CEILING_BYTES,
        bool $spillToDiskEnabled = true
    ) {
        if ($memoryCeilingBytes < 1 || $memoryCeilingBytes > self::HARD_MEMORY_CEILING_BYTES) {
            throw DomainException::validation('Memory ceiling must be between 1 byte and 512 MB.', [
                'memory_ceiling_bytes' => $memoryCeilingBytes,
                'hard_ceiling_bytes' => self::HARD_MEMORY_CEILING_BYTES,
            ]);
        }

        $this->memoryCeilingBytes = $memoryCeilingBytes;
        $this->spillToDiskEnabled = $spillToDiskEnabled;
    }

    /**
     * @param array<string, mixed> $querySpec
     * @param array<string, array{rows?: int, avg_row_bytes?: int}> $sourceStats
     * @return array{
     *     plan_id: string,
     *     strategy: string,
     *     pushed_predicates: array<string, array<string, mixed>>,
     *     execution_order: list<string>,
     *     estimated_cost: float,
     *     estimated_memory_bytes: int,
     *     memory_ceiling_bytes: int,
     *     spill_required: bool,
     *     r22_bitmap_prefilter: bool
     * }
     */
    public function plan(array $querySpec, array $sourceStats = []): array
    {
        /** @var array<string, array<string, mixed>> $pushedPredicates */
        $pushedPredicates = [];
        /** @var array<string, array{rows: int, cost: float, memory_bytes: int}> $sourceEstimates */
        $sourceEstimates = [];

        $hasBitmapFilterablePredicate = false;
        $hasLargeSource = false;

        foreach (self::SOURCE_PREDICATE_MAP as $source => $allowedPredicates) {
            $pushed = [];
            $selectivity = 1.0;

            foreach ($allowedPredicates as $predicate) {
                if (array_key_exists($predicate, $querySpec) && $querySpec[$predicate] !== null && $querySpec[$predicate] !== '') {
                    $pushed[$predicate] = $querySpec[$predicate];
                    $selectivity *= array_key_exists($predicate, self::PREDICATE_SELECTIVITY) ? self::PREDICATE_SELECTIVITY[$predicate] : 0.5;

                    if (in_array($predicate, ['tenant_id', 'status', 'quote_id', 'signature_status', 'currency'], true)) {
                        $hasBitmapFilterablePredicate = true;
                    }
                }
            }

            $pushedPredicates[$source] = $pushed;

            $defaultStat = self::DEFAULT_SOURCE_STATS[$source];
            $rawRows = max(1, (int) ($sourceStats[$source]['rows'] ?? $defaultStat['rows']));
            $avgRowBytes = max(64, (int) ($sourceStats[$source]['avg_row_bytes'] ?? $defaultStat['avg_row_bytes']));

            if ($rawRows >= 100000) {
                $hasLargeSource = true;
            }

            $estimatedRows = max(1, (int) round($rawRows * $selectivity));
            $memoryBytes = $estimatedRows * $avgRowBytes;
            $scanCost = ($rawRows * 0.001) + ($estimatedRows * 0.05);

            $sourceEstimates[$source] = [
                'rows' => $estimatedRows,
                'cost' => $scanCost,
                'memory_bytes' => $memoryBytes,
            ];
        }

        $executionOrder = array_keys($sourceEstimates);
        usort(
            $executionOrder,
            static function (string $a, string $b) use ($sourceEstimates): int {
                $rowCmp = $sourceEstimates[$a]['rows'] <=> $sourceEstimates[$b]['rows'];
                if ($rowCmp !== 0) {
                    return $rowCmp;
                }

                return strcmp($a, $b);
            }
        );

        $totalCost = 0.0;
        $totalMemoryBytes = 0;
        foreach ($sourceEstimates as $estimate) {
            $totalCost += $estimate['cost'];
            $totalMemoryBytes += $estimate['memory_bytes'];
        }

        $spillRequired = $totalMemoryBytes > $this->memoryCeilingBytes;
        $bitmapPrefilter = $hasBitmapFilterablePredicate || $hasLargeSource;

        $hasQuoteId = isset($querySpec['quote_id']) && $querySpec['quote_id'] !== '';
        $hasQueryText = isset($querySpec['query_text']) && is_string($querySpec['query_text']) && trim($querySpec['query_text']) !== '';

        if ($hasQuoteId) {
            $strategy = 'point_lookup_join';
        } elseif ($spillRequired) {
            $strategy = 'external_spill_merge_fusion';
        } elseif ($hasQueryText) {
            $strategy = 'bitmap_prefilter_rrf_fusion';
        } else {
            $strategy = 'predicate_pushdown_hash_join';
        }

        try {
            $planSeed = json_encode([
                'strategy' => $strategy,
                'pushed_predicates' => $pushedPredicates,
                'execution_order' => $executionOrder,
                'memory_ceiling_bytes' => $this->memoryCeilingBytes,
            ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            $planSeed = $strategy . '|' . implode(',', $executionOrder);
        }

        $planId = 'plan_' . substr(hash('sha256', $planSeed), 0, 16);

        return [
            'plan_id' => $planId,
            'strategy' => $strategy,
            'pushed_predicates' => $pushedPredicates,
            'execution_order' => $executionOrder,
            'estimated_cost' => round($totalCost, 3),
            'estimated_memory_bytes' => $totalMemoryBytes,
            'memory_ceiling_bytes' => $this->memoryCeilingBytes,
            'spill_required' => $spillRequired,
            'r22_bitmap_prefilter' => $bitmapPrefilter,
        ];
    }

    /**
     * @template TRecord
     * @param list<TRecord> $records
     * @param callable(TRecord): (int|float|string) $sortKeyFn
     * @return array{records: list<TRecord>, spilled: bool, spill_partitions: int, peak_estimated_bytes: int}
     */
    public function executeWithSpill(
        array $records,
        callable $sortKeyFn,
        int $estimatedBytesPerRecord = 2048
    ): array {
        if ($estimatedBytesPerRecord < 1) {
            throw DomainException::validation('Estimated bytes per record must be >= 1.', [
                'estimated_bytes_per_record' => $estimatedBytesPerRecord,
            ]);
        }

        $recordCount = count($records);
        $estimatedTotalBytes = $recordCount * $estimatedBytesPerRecord;

        if ($estimatedTotalBytes <= $this->memoryCeilingBytes) {
            $sorted = $this->sortInMemory($records, $sortKeyFn);

            return [
                'records' => $sorted,
                'spilled' => false,
                'spill_partitions' => 0,
                'peak_estimated_bytes' => $estimatedTotalBytes,
            ];
        }

        if (!$this->spillToDiskEnabled) {
            throw DomainException::memoryLimitExceeded(
                'Query execution exceeded memory ceiling with spill-to-disk disabled.',
                [
                    'estimated_bytes' => $estimatedTotalBytes,
                    'memory_ceiling_bytes' => $this->memoryCeilingBytes,
                ]
            );
        }

        $chunkSize = max(1, (int) floor($this->memoryCeilingBytes / $estimatedBytesPerRecord));
        $tempDir = rtrim(sys_get_temp_dir(), DIRECTORY_SEPARATOR);
        /** @var list<string> $spillFiles */
        $spillFiles = [];
        /** @var array<int, resource> $handles */
        $handles = [];

        try {
            $chunks = array_chunk($records, $chunkSize);
            foreach ($chunks as $chunk) {
                $sortedChunk = $this->sortInMemory($chunk, $sortKeyFn);
                $spillPath = $tempDir . DIRECTORY_SEPARATOR . 'r20_f06_spill_' . bin2hex(random_bytes(8)) . '.jsonl';
                $writeHandle = fopen($spillPath, 'wb');
                if ($writeHandle === false) {
                    throw DomainException::memoryLimitExceeded('Unable to open temporary spill partition.', [
                        'memory_ceiling_bytes' => $this->memoryCeilingBytes,
                    ]);
                }

                $spillFiles[] = $spillPath;

                try {
                    foreach ($sortedChunk as $record) {
                        $line = json_encode(
                            ['k' => $sortKeyFn($record), 'r' => $record],
                            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
                        );
                        fwrite($writeHandle, $line . "\n");
                    }
                } catch (JsonException $e) {
                    throw DomainException::validation('Unable to serialize spill record.', [
                        'reason' => $e->getMessage(),
                    ]);
                } finally {
                    fclose($writeHandle);
                }
            }

            /** @var array<int, array{k: int|float|string, r: TRecord}> $heads */
            $heads = [];
            foreach ($spillFiles as $idx => $path) {
                $readHandle = fopen($path, 'rb');
                if ($readHandle === false) {
                    throw DomainException::memoryLimitExceeded('Unable to read temporary spill partition.', [
                        'partition' => $idx,
                    ]);
                }
                $handles[$idx] = $readHandle;
                $first = $this->readNextSpillEntry($readHandle);
                if ($first !== null) {
                    $heads[$idx] = $first;
                }
            }

            /** @var list<TRecord> $merged */
            $merged = [];
            while ($heads !== []) {
                $bestIdx = null;
                $bestKey = null;

                foreach ($heads as $idx => $entry) {
                    if ($bestIdx === null || self::compareKeys($entry['k'], $bestKey) < 0) {
                        $bestIdx = $idx;
                        $bestKey = $entry['k'];
                    }
                }

                $merged[] = $heads[$bestIdx]['r'];
                $next = $this->readNextSpillEntry($handles[$bestIdx]);
                if ($next !== null) {
                    $heads[$bestIdx] = $next;
                } else {
                    unset($heads[$bestIdx]);
                }
            }

            $peakBytes = min($estimatedTotalBytes, $chunkSize * $estimatedBytesPerRecord);

            return [
                'records' => $merged,
                'spilled' => true,
                'spill_partitions' => count($spillFiles),
                'peak_estimated_bytes' => $peakBytes,
            ];
        } finally {
            foreach ($handles as $handle) {
                fclose($handle);
            }
            foreach ($spillFiles as $path) {
                if (is_file($path)) {
                    @unlink($path);
                }
            }
        }
    }

    /**
     * @template TRecord
     * @param list<TRecord> $records
     * @param callable(TRecord): (int|float|string) $sortKeyFn
     * @return list<TRecord>
     */
    private function sortInMemory(array $records, callable $sortKeyFn): array
    {
        /** @var list<array{k: int|float|string, idx: int, r: TRecord}> $decorated */
        $decorated = [];
        foreach ($records as $idx => $record) {
            $decorated[] = [
                'k' => $sortKeyFn($record),
                'idx' => $idx,
                'r' => $record,
            ];
        }

        usort(
            $decorated,
            static function (array $a, array $b): int {
                $cmp = self::compareKeys($a['k'], $b['k']);
                if ($cmp !== 0) {
                    return $cmp;
                }

                return $a['idx'] <=> $b['idx'];
            }
        );

        /** @var list<TRecord> $sorted */
        $sorted = [];
        foreach ($decorated as $item) {
            $sorted[] = $item['r'];
        }

        return $sorted;
    }

    /**
     * @param resource $handle
     * @return array{k: int|float|string, r: mixed}|null
     */
    private function readNextSpillEntry($handle): ?array
    {
        $line = fgets($handle);
        if ($line === false) {
            return null;
        }

        $trimmed = trim($line);
        if ($trimmed === '') {
            return null;
        }

        try {
            $decoded = json_decode($trimmed, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw DomainException::validation('Corrupted spill partition entry.', [
                'reason' => $e->getMessage(),
            ]);
        }

        if (!is_array($decoded) || !array_key_exists('k', $decoded) || !array_key_exists('r', $decoded)) {
            return null;
        }

        $key = $decoded['k'];
        if (!is_int($key) && !is_float($key) && !is_string($key)) {
            $key = (string) $key;
        }

        return [
            'k' => $key,
            'r' => $decoded['r'],
        ];
    }

    /**
     * @param int|float|string $a
     * @param int|float|string|null $b
     */
    private static function compareKeys(int|float|string $a, int|float|string|null $b): int
    {
        if ($b === null) {
            return -1;
        }

        if ((is_int($a) || is_float($a)) && (is_int($b) || is_float($b))) {
            return $a <=> $b;
        }

        return strcmp((string) $a, (string) $b);
    }
}
