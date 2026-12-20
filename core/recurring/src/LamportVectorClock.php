<?php

declare(strict_types=1);

namespace Core\Recurring;

final class LamportVectorClock
{
    /**
     * @param array<string, int> $vector
     * @return array{lamport: int, vector: array<string, int>}
     */
    public static function tick(array $vector, string $nodeId, int $currentLamport = 0): array
    {
        $normalizedNodeId = trim($nodeId);
        if ($normalizedNodeId === '') {
            throw new DomainException(
                'Node identifier must be a non-empty string.',
                'INVALID_NODE_ID',
                422
            );
        }

        $normalized = self::normalizeVector($vector);
        $normalized[$normalizedNodeId] = ($normalized[$normalizedNodeId] ?? 0) + 1;
        ksort($normalized, SORT_STRING);

        $sum = 0;
        $max = 0;
        foreach ($normalized as $value) {
            $sum += $value;
            if ($value > $max) {
                $max = $value;
            }
        }

        $lamport = max($sum, $max, max(0, $currentLamport) + 1);

        return [
            'lamport' => $lamport,
            'vector' => $normalized,
        ];
    }

    /**
     * @param array<string, int> $localVector
     * @param array<string, int> $remoteVector
     * @return array{lamport: int, vector: array<string, int>}
     */
    public static function merge(
        array $localVector,
        array $remoteVector,
        int $localLamport = 0,
        int $remoteLamport = 0
    ): array {
        $local = self::normalizeVector($localVector);
        $remote = self::normalizeVector($remoteVector);

        $allNodes = array_unique(array_merge(array_keys($local), array_keys($remote)));
        sort($allNodes, SORT_STRING);

        $merged = [];
        foreach ($allNodes as $node) {
            $merged[$node] = max($local[$node] ?? 0, $remote[$node] ?? 0);
        }

        $lamport = max(0, $localLamport, $remoteLamport) + 1;

        return [
            'lamport' => $lamport,
            'vector' => $merged,
        ];
    }

    /**
     * Compare two vector clocks causally.
     *
     * Returns:
     *  -1 if $a happens-before $b
     *   1 if $b happens-before $a
     *   0 if equal or concurrent
     *
     * @param array<string, int> $a
     * @param array<string, int> $b
     */
    public static function compare(array $a, array $b): int
    {
        $normA = self::normalizeVector($a);
        $normB = self::normalizeVector($b);

        $nodes = array_unique(array_merge(array_keys($normA), array_keys($normB)));
        $aLess = false;
        $bLess = false;

        foreach ($nodes as $node) {
            $va = $normA[$node] ?? 0;
            $vb = $normB[$node] ?? 0;
            if ($va < $vb) {
                $aLess = true;
            } elseif ($va > $vb) {
                $bLess = true;
            }
        }

        if ($aLess && !$bLess) {
            return -1;
        }
        if ($bLess && !$aLess) {
            return 1;
        }

        return 0;
    }

    /**
     * @param array<string, int> $a
     * @param array<string, int> $b
     */
    public static function isConcurrent(array $a, array $b): bool
    {
        $normA = self::normalizeVector($a);
        $normB = self::normalizeVector($b);

        $nodes = array_unique(array_merge(array_keys($normA), array_keys($normB)));
        $aLess = false;
        $bLess = false;

        foreach ($nodes as $node) {
            $va = $normA[$node] ?? 0;
            $vb = $normB[$node] ?? 0;
            if ($va < $vb) {
                $aLess = true;
            } elseif ($va > $vb) {
                $bLess = true;
            }
        }

        return $aLess && $bLess;
    }

    /**
     * @param array<string|int, mixed> $vector
     * @return array<string, int>
     */
    public static function normalizeVector(array $vector): array
    {
        $normalized = [];
        foreach ($vector as $node => $counter) {
            $nodeKey = trim((string) $node);
            if ($nodeKey === '') {
                continue;
            }
            $intVal = is_numeric($counter) ? (int) $counter : 0;
            $normalized[$nodeKey] = max(0, $intVal);
        }
        ksort($normalized, SORT_STRING);

        return $normalized;
    }
}
