<?php

declare(strict_types=1);

namespace Core\Recurring;

final class DeltaReconciler
{
    public const OP_UPSERT_SUBSCRIPTION = 'UPSERT_SUBSCRIPTION';
    public const OP_RECORD_USAGE = 'RECORD_USAGE';
    public const OP_DUNNING_EVENT = 'DUNNING_EVENT';
    public const OP_CANCEL_SUBSCRIPTION = 'CANCEL_SUBSCRIPTION';

    /** @var list<string> */
    public const ALLOWED_OPS = [
        self::OP_UPSERT_SUBSCRIPTION,
        self::OP_RECORD_USAGE,
        self::OP_DUNNING_EVENT,
        self::OP_CANCEL_SUBSCRIPTION,
    ];

    /**
     * @param array<string, mixed> $baseState
     * @param array<int, mixed> $deltas
     * @return array{
     *     state: array{
     *         lamport: int,
     *         vector: array<string, int>,
     *         subscriptions: array<string, array<string, mixed>>,
     *         dunning_attempts: array<string, mixed>,
     *         usage_counters: array<string, string>
     *     },
     *     lamport: int,
     *     vector: array<string, int>,
     *     applied_deltas: list<array<string, mixed>>,
     *     conflicts_resolved: int,
     *     delta_log: list<array<string, mixed>>
     * }
     */
    public function reconcile(array $baseState, array $deltas): array
    {
        $currentLamport = max(0, (int) ($baseState['lamport'] ?? 0));
        $rawVector = is_array($baseState['vector'] ?? null) ? $baseState['vector'] : [];
        $currentVector = LamportVectorClock::normalizeVector($rawVector);

        /** @var array<string, array<string, mixed>> $subscriptions */
        $subscriptions = [];
        if (is_array($baseState['subscriptions'] ?? null)) {
            foreach ($baseState['subscriptions'] as $subId => $subData) {
                if (is_array($subData)) {
                    $subscriptions[(string) $subId] = $subData;
                }
            }
        }

        /** @var array<string, mixed> $dunningAttempts */
        $dunningAttempts = is_array($baseState['dunning_attempts'] ?? null)
            ? $baseState['dunning_attempts']
            : [];

        /** @var array<string, string> $usageCounters */
        $usageCounters = [];
        if (is_array($baseState['usage_counters'] ?? null)) {
            foreach ($baseState['usage_counters'] as $counterKey => $counterVal) {
                $usageCounters[(string) $counterKey] = $this->normalizeDecimal($counterVal);
            }
        }

        /** @var list<array<string, mixed>> $existingLog */
        $existingLog = [];
        /** @var array<string, true> $seenDeltaIds */
        $seenDeltaIds = [];
        if (is_array($baseState['delta_log'] ?? null)) {
            foreach ($baseState['delta_log'] as $entry) {
                if (is_array($entry) && is_string($entry['delta_id'] ?? null) && $entry['delta_id'] !== '') {
                    $existingLog[] = $entry;
                    $seenDeltaIds[$entry['delta_id']] = true;
                }
            }
        }

        /** @var list<array<string, mixed>> $normalizedDeltas */
        $normalizedDeltas = [];
        foreach ($deltas as $index => $rawDelta) {
            if (!is_array($rawDelta)) {
                throw new DomainException(
                    sprintf('Delta at index %d must be an associative array.', $index),
                    'INVALID_DELTA',
                    422
                );
            }
            $normalizedDeltas[] = $this->normalizeDelta($rawDelta, $index);
        }

        usort($normalizedDeltas, [$this, 'compareDeltaOrder']);

        /** @var array<string, array{lamport: int, node_id: string, delta_id: string, vector: array<string, int>}> $lwwTracker */
        $lwwTracker = [];
        foreach ($subscriptions as $subId => $subData) {
            if (isset($subData['_lww']) && is_array($subData['_lww'])) {
                $lwwTracker[$subId] = [
                    'lamport' => (int) ($subData['_lww']['lamport'] ?? 0),
                    'node_id' => (string) ($subData['_lww']['node_id'] ?? ''),
                    'delta_id' => (string) ($subData['_lww']['delta_id'] ?? ''),
                    'vector' => LamportVectorClock::normalizeVector(
                        is_array($subData['_lww']['vector'] ?? null) ? $subData['_lww']['vector'] : []
                    ),
                ];
            }
        }

        $appliedDeltas = [];
        $conflictsResolved = 0;

        foreach ($normalizedDeltas as $delta) {
            $deltaId = (string) $delta['delta_id'];
            if (isset($seenDeltaIds[$deltaId])) {
                continue;
            }

            $nodeId = (string) $delta['node_id'];
            $deltaLamport = (int) $delta['lamport'];
            /** @var array<string, int> $deltaVector */
            $deltaVector = $delta['vector'];
            $op = (string) $delta['op'];
            $subscriptionId = (string) $delta['subscription_id'];
            /** @var array<string, mixed> $payload */
            $payload = $delta['payload'];

            if ($deltaVector === []) {
                $ticked = LamportVectorClock::tick($currentVector, $nodeId, max($currentLamport, $deltaLamport - 1));
                $deltaVector = $ticked['vector'];
                if ($deltaLamport === 0) {
                    $deltaLamport = $ticked['lamport'];
                }
            }

            $mergedClock = LamportVectorClock::merge($currentVector, $deltaVector, $currentLamport, $deltaLamport);
            $currentLamport = $mergedClock['lamport'];
            $currentVector = $mergedClock['vector'];

            $delta['lamport'] = $deltaLamport;
            $delta['vector'] = $deltaVector;

            if ($op === self::OP_RECORD_USAGE) {
                $quantity = $this->extractUsageQuantity($payload);
                $metric = is_string($payload['metric'] ?? null) ? trim($payload['metric']) : '';
                $counterKey = $metric !== '' ? $subscriptionId . ':' . $metric : $subscriptionId;
                $existingVal = $usageCounters[$counterKey] ?? '0.0000';
                $updatedVal = bcadd($existingVal, $quantity, 4);
                $usageCounters[$counterKey] = $updatedVal;

                if (isset($subscriptions[$subscriptionId])) {
                    $subscriptions[$subscriptionId]['usage_units'] = $updatedVal;
                }
            } else {
                $incomingMeta = [
                    'lamport' => $deltaLamport,
                    'node_id' => $nodeId,
                    'delta_id' => $deltaId,
                    'vector' => $deltaVector,
                ];

                $shouldApply = true;
                if (isset($lwwTracker[$subscriptionId])) {
                    $existingMeta = $lwwTracker[$subscriptionId];
                    $isConcurrent = LamportVectorClock::isConcurrent($existingMeta['vector'], $deltaVector);
                    $cmp = $this->compareLwwTuples($incomingMeta, $existingMeta);

                    if ($isConcurrent) {
                        $conflictsResolved++;
                    } elseif ($cmp < 0) {
                        $conflictsResolved++;
                    }

                    if ($cmp < 0) {
                        $shouldApply = false;
                    }
                }

                if ($shouldApply) {
                    $lwwTracker[$subscriptionId] = $incomingMeta;

                    if ($op === self::OP_UPSERT_SUBSCRIPTION) {
                        $existingSub = $subscriptions[$subscriptionId] ?? ['subscription_id' => $subscriptionId];
                        $mergedSub = array_merge($existingSub, $payload);
                        $mergedSub['subscription_id'] = $subscriptionId;
                        if (!isset($mergedSub['status']) || !is_string($mergedSub['status']) || $mergedSub['status'] === '') {
                            $mergedSub['status'] = 'ACTIVE';
                        }
                        $mergedSub['updated_lamport'] = $deltaLamport;
                        $mergedSub['updated_node_id'] = $nodeId;
                        $mergedSub['_lww'] = $incomingMeta;
                        $subscriptions[$subscriptionId] = $mergedSub;
                    } elseif ($op === self::OP_DUNNING_EVENT) {
                        $existingAttempts = is_array($dunningAttempts[$subscriptionId] ?? null)
                            ? $dunningAttempts[$subscriptionId]
                            : [
                                'subscription_id' => $subscriptionId,
                                'attempt_count' => 0,
                                'stage' => 'GRACE_PERIOD',
                                'history' => [],
                            ];

                        $history = is_array($existingAttempts['history'] ?? null) ? $existingAttempts['history'] : [];
                        $history[] = [
                            'delta_id' => $deltaId,
                            'node_id' => $nodeId,
                            'lamport' => $deltaLamport,
                            'stage' => (string) ($payload['stage'] ?? $payload['dunning_stage'] ?? 'RETRY_1'),
                            'decline_code' => isset($payload['decline_code']) ? (string) $payload['decline_code'] : null,
                            'status' => (string) ($payload['status'] ?? 'ATTEMPTED'),
                        ];

                        $attemptCount = isset($payload['attempt_count']) && is_numeric($payload['attempt_count'])
                            ? max((int) ($existingAttempts['attempt_count'] ?? 0), (int) $payload['attempt_count'])
                            : ((int) ($existingAttempts['attempt_count'] ?? 0)) + 1;

                        $stage = (string) ($payload['stage'] ?? $payload['dunning_stage'] ?? $existingAttempts['stage'] ?? 'RETRY_1');

                        $dunningAttempts[$subscriptionId] = [
                            'subscription_id' => $subscriptionId,
                            'attempt_count' => $attemptCount,
                            'stage' => $stage,
                            'last_delta_id' => $deltaId,
                            'last_lamport' => $deltaLamport,
                            'decline_code' => isset($payload['decline_code']) ? (string) $payload['decline_code'] : null,
                            'history' => $history,
                        ];

                        $existingSub = $subscriptions[$subscriptionId] ?? [
                            'subscription_id' => $subscriptionId,
                            'status' => 'DUNNING',
                        ];
                        $existingSub['failed_attempts'] = $attemptCount;
                        $existingSub['dunning_stage'] = $stage;
                        if (isset($payload['decline_code']) && is_string($payload['decline_code'])) {
                            $existingSub['bank_decline_code'] = $payload['decline_code'];
                        }
                        if (isset($payload['days_past_due']) && is_numeric($payload['days_past_due'])) {
                            $existingSub['days_past_due'] = max(0, (int) $payload['days_past_due']);
                        }
                        if (isset($payload['payment_recovered'])) {
                            $existingSub['payment_recovered'] = (bool) $payload['payment_recovered'];
                        }
                        $existingSub['updated_lamport'] = $deltaLamport;
                        $existingSub['updated_node_id'] = $nodeId;
                        $existingSub['_lww'] = $incomingMeta;
                        $subscriptions[$subscriptionId] = $existingSub;
                    } elseif ($op === self::OP_CANCEL_SUBSCRIPTION) {
                        $existingSub = $subscriptions[$subscriptionId] ?? ['subscription_id' => $subscriptionId];
                        $existingSub['subscription_id'] = $subscriptionId;
                        $existingSub['status'] = 'CANCELLED';
                        $existingSub['dunning_stage'] = 'CANCELLED';
                        $existingSub['cancel_reason'] = isset($payload['reason']) && is_string($payload['reason'])
                            ? $payload['reason']
                            : 'USER_CANCELLED';
                        $existingSub['cancelled_at_lamport'] = $deltaLamport;
                        $existingSub['updated_lamport'] = $deltaLamport;
                        $existingSub['updated_node_id'] = $nodeId;
                        $existingSub['_lww'] = $incomingMeta;
                        $subscriptions[$subscriptionId] = $existingSub;
                    }
                }
            }

            $seenDeltaIds[$deltaId] = true;
            $appliedDeltas[] = $delta;
            $existingLog[] = $delta;
        }

        ksort($subscriptions, SORT_STRING);
        ksort($dunningAttempts, SORT_STRING);
        ksort($usageCounters, SORT_STRING);
        usort($existingLog, [$this, 'compareDeltaOrder']);

        return [
            'state' => [
                'lamport' => $currentLamport,
                'vector' => $currentVector,
                'subscriptions' => $subscriptions,
                'dunning_attempts' => $dunningAttempts,
                'usage_counters' => $usageCounters,
            ],
            'lamport' => $currentLamport,
            'vector' => $currentVector,
            'applied_deltas' => $appliedDeltas,
            'conflicts_resolved' => $conflictsResolved,
            'delta_log' => ($existingLog),
        ];
    }

    /**
     * @param array<int, mixed> $deltaLog
     * @return list<array<string, mixed>>
     */
    public function extractDeltasSince(array $deltaLog, int $sinceLamport): array
    {
        $filtered = [];
        foreach ($deltaLog as $delta) {
            if (!is_array($delta)) {
                continue;
            }
            $lamport = (int) ($delta['lamport'] ?? 0);
            if ($lamport > $sinceLamport) {
                $filtered[] = $delta;
            }
        }

        usort($filtered, [$this, 'compareDeltaOrder']);

        return $filtered;
    }

    /**
     * @param array<string, mixed> $rawDelta
     * @return array<string, mixed>
     */
    private function normalizeDelta(array $rawDelta, int $index): array
    {
        $deltaId = is_string($rawDelta['delta_id'] ?? null) ? trim($rawDelta['delta_id']) : '';
        if ($deltaId === '') {
            throw new DomainException(
                sprintf('Delta at index %d requires a non-empty delta_id.', $index),
                'INVALID_DELTA_ID',
                422
            );
        }

        $nodeId = is_string($rawDelta['node_id'] ?? null) ? trim($rawDelta['node_id']) : '';
        if ($nodeId === '') {
            throw new DomainException(
                sprintf('Delta %s requires a non-empty node_id.', $deltaId),
                'INVALID_NODE_ID',
                422
            );
        }

        $op = is_string($rawDelta['op'] ?? null) ? strtoupper(trim($rawDelta['op'])) : '';
        if (!in_array($op, self::ALLOWED_OPS, true)) {
            throw new DomainException(
                sprintf('Unsupported delta operation "%s" on delta %s.', $op, $deltaId),
                'INVALID_DELTA_OP',
                422
            );
        }

        $subscriptionId = is_string($rawDelta['subscription_id'] ?? null)
            ? trim($rawDelta['subscription_id'])
            : '';
        if ($subscriptionId === '') {
            throw new DomainException(
                sprintf('Delta %s requires a non-empty subscription_id.', $deltaId),
                'INVALID_SUBSCRIPTION_ID',
                422
            );
        }

        $lamport = isset($rawDelta['lamport']) && is_numeric($rawDelta['lamport'])
            ? max(0, (int) $rawDelta['lamport'])
            : 0;

        $vector = is_array($rawDelta['vector'] ?? null)
            ? LamportVectorClock::normalizeVector($rawDelta['vector'])
            : [];

        $payload = is_array($rawDelta['payload'] ?? null) ? $rawDelta['payload'] : [];

        return [
            'delta_id' => $deltaId,
            'node_id' => $nodeId,
            'lamport' => $lamport,
            'vector' => $vector,
            'op' => $op,
            'subscription_id' => $subscriptionId,
            'payload' => $payload,
        ];
    }

    /**
     * @param array<string, mixed> $a
     * @param array<string, mixed> $b
     */
    private function compareDeltaOrder(array $a, array $b): int
    {
        $lamportCmp = ((int) ($a['lamport'] ?? 0)) <=> ((int) ($b['lamport'] ?? 0));
        if ($lamportCmp !== 0) {
            return $lamportCmp;
        }

        $nodeCmp = strcmp((string) ($a['node_id'] ?? ''), (string) ($b['node_id'] ?? ''));
        if ($nodeCmp !== 0) {
            return $nodeCmp;
        }

        return strcmp((string) ($a['delta_id'] ?? ''), (string) ($b['delta_id'] ?? ''));
    }

    /**
     * @param array{lamport: int, node_id: string, delta_id: string, vector: array<string, int>} $a
     * @param array{lamport: int, node_id: string, delta_id: string, vector: array<string, int>} $b
     */
    private function compareLwwTuples(array $a, array $b): int
    {
        $lamportCmp = $a['lamport'] <=> $b['lamport'];
        if ($lamportCmp !== 0) {
            return $lamportCmp;
        }

        $nodeCmp = strcmp($a['node_id'], $b['node_id']);
        if ($nodeCmp !== 0) {
            return $nodeCmp;
        }

        return strcmp($a['delta_id'], $b['delta_id']);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function extractUsageQuantity(array $payload): string
    {
        $raw = $payload['quantity']
            ?? $payload['usage_units']
            ?? $payload['units']
            ?? $payload['amount']
            ?? '0';

        $decimal = $this->normalizeDecimal($raw);
        if (bccomp($decimal, '0.0000', 4) < 0) {
            throw new DomainException(
                'Usage quantity must be non-negative for CRDT G-Counter semantics.',
                'INVALID_USAGE_QUANTITY',
                422
            );
        }

        return $decimal;
    }

    private function normalizeDecimal(mixed $value): string
    {
        if (is_int($value)) {
            return bcadd((string) $value, '0', 4);
        }
        if (is_float($value)) {
            return bcadd(number_format($value, 4, '.', ''), '0', 4);
        }
        if (is_string($value) && is_numeric(trim($value))) {
            return bcadd(trim($value), '0', 4);
        }

        throw new DomainException(
            'Numeric decimal value required for usage counter calculation.',
            'INVALID_NUMERIC_VALUE',
            422
        );
    }
}
