<?php

declare(strict_types=1);

namespace Core\Recurring;

final class SnapshotCompactor
{
    public const DEFAULT_MAX_DELTAS = 64;

    /**
     * @param array<string, mixed> $state
     * @param list<array<string, mixed>> $deltaLog
     * @return array{
     *     compacted: bool,
     *     retained_deltas: list<array<string, mixed>>,
     *     compacted_count: int,
     *     compacted_up_to_lamport: int,
     *     snapshot_digest: string
     * }
     */
    public function compact(
        array $state,
        array $deltaLog,
        int $maxRetainedDeltas = self::DEFAULT_MAX_DELTAS
    ): array {
        if ($maxRetainedDeltas < 0) {
            throw new DomainException(
                'maxRetainedDeltas must be greater than or equal to 0.',
                'INVALID_COMPACTION_LIMIT',
                422
            );
        }

        $sortedDeltas = $deltaLog;
        usort($sortedDeltas, static function (array $a, array $b): int {
            $lamportCmp = ((int) ($a['lamport'] ?? 0)) <=> ((int) ($b['lamport'] ?? 0));
            if ($lamportCmp !== 0) {
                return $lamportCmp;
            }
            $nodeCmp = strcmp((string) ($a['node_id'] ?? ''), (string) ($b['node_id'] ?? ''));
            if ($nodeCmp !== 0) {
                return $nodeCmp;
            }

            return strcmp((string) ($a['delta_id'] ?? ''), (string) ($b['delta_id'] ?? ''));
        });

        $total = count($sortedDeltas);
        $compacted = false;
        $compactedCount = 0;
        $compactedUpToLamport = 0;
        $retainedDeltas = $sortedDeltas;

        if ($total > $maxRetainedDeltas) {
            $compacted = true;
            $compactedCount = $total - $maxRetainedDeltas;
            $compactedSlice = array_slice($sortedDeltas, 0, $compactedCount);
            $retainedDeltas = $maxRetainedDeltas === 0
                ? []
                : array_slice($sortedDeltas, $compactedCount);
            $lastCompacted = $compactedSlice[$compactedCount - 1];
            $compactedUpToLamport = (int) ($lastCompacted['lamport'] ?? 0);
        }

        $canonicalState = $this->canonicalize($state);
        $encoded = json_encode(
            $canonicalState,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
        $snapshotDigest = hash('sha256', $encoded);

        return [
            'compacted' => $compacted,
            'retained_deltas' => $retainedDeltas,
            'compacted_count' => $compactedCount,
            'compacted_up_to_lamport' => $compactedUpToLamport,
            'snapshot_digest' => $snapshotDigest,
        ];
    }

    private function canonicalize(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $list = [];
            foreach ($value as $item) {
                $list[] = $this->canonicalize($item);
            }

            return $list;
        }

        ksort($value, SORT_STRING);
        $result = [];
        foreach ($value as $key => $item) {
            $result[(string) $key] = $this->canonicalize($item);
        }

        return $result;
    }
}
