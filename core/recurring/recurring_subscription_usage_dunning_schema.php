<?php

declare(strict_types=1);

namespace Core\Recurring;

final class RecurringSubscriptionUsageDunningSchema
{
    public const SCHEMA_VERSION = 'internal.core.v1';
    public const FEATURE_ID = 'R20-F03';
    public const CANONICAL_OWNER = 'R20';
    public const EVENT_TYPE = 'com.meridian.r20.recurring_subscription_usage_dunning.v1';
    public const EVENT_SOURCE = '/invoise_rj/core/recurring/r20-f03';

    /** @var list<string> */
    public const VALID_STATUSES = [
        'QUEUED',
        'VALIDATED',
        'SYNCHRONIZED',
        'COMPACTED',
        'ACTIVE',
        'DUNNING',
        'RECOVERED',
        'SUSPENDED',
        'DEGRADED_FALLBACK',
        'COMPLETED',
        'SETTLED',
        'ARCHIVED',
        'FAILED',
        'CANCELLED',
    ];

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     valid: bool,
     *     errors: list<string>,
     *     normalized: array<string, mixed>
     * }
     */
    public function validateExecutePayload(array $payload): array
    {
        $errors = [];

        $schemaVersion = self::SCHEMA_VERSION;
        if (array_key_exists('schema_version', $payload) && $payload['schema_version'] !== null) {
            if (!is_string($payload['schema_version']) || $payload['schema_version'] !== self::SCHEMA_VERSION) {
                $errors[] = sprintf('schema_version must equal "%s".', self::SCHEMA_VERSION);
            } else {
                $schemaVersion = $payload['schema_version'];
            }
        }

        $subscriptionId = null;
        if (array_key_exists('subscription_id', $payload) && $payload['subscription_id'] !== null) {
            if (!is_string($payload['subscription_id']) || trim($payload['subscription_id']) === '') {
                $errors[] = 'subscription_id must be a non-empty string when provided.';
            } else {
                $subscriptionId = trim($payload['subscription_id']);
            }
        }

        $deltas = [];
        $hasDeltas = false;
        if (array_key_exists('deltas', $payload) && $payload['deltas'] !== null) {
            if (!is_array($payload['deltas'])) {
                $errors[] = 'deltas must be an array of delta operations.';
            } else {
                $hasDeltas = count($payload['deltas']) > 0;
                foreach ($payload['deltas'] as $idx => $delta) {
                    if (!is_array($delta)) {
                        $errors[] = sprintf('deltas[%s] must be an object.', (string) $idx);
                        continue;
                    }
                    $deltaId = is_string($delta['delta_id'] ?? null) ? trim($delta['delta_id']) : '';
                    $deltaNodeId = is_string($delta['node_id'] ?? null) ? trim($delta['node_id']) : '';
                    $deltaOp = is_string($delta['op'] ?? null) ? strtoupper(trim($delta['op'])) : '';
                    $deltaSubId = is_string($delta['subscription_id'] ?? null) ? trim($delta['subscription_id']) : '';

                    if ($deltaId === '') {
                        $errors[] = sprintf('deltas[%s].delta_id is required.', (string) $idx);
                    }
                    if ($deltaNodeId === '') {
                        $errors[] = sprintf('deltas[%s].node_id is required.', (string) $idx);
                    }
                    if (!in_array($deltaOp, DeltaReconciler::ALLOWED_OPS, true)) {
                        $errors[] = sprintf('deltas[%s].op "%s" is not supported.', (string) $idx, $deltaOp);
                    }
                    if ($deltaSubId === '') {
                        $errors[] = sprintf('deltas[%s].subscription_id is required.', (string) $idx);
                    }

                    $deltas[] = [
                        'delta_id' => $deltaId,
                        'node_id' => $deltaNodeId,
                        'lamport' => isset($delta['lamport']) && is_numeric($delta['lamport'])
                            ? max(0, (int) $delta['lamport'])
                            : 0,
                        'vector' => is_array($delta['vector'] ?? null)
                            ? LamportVectorClock::normalizeVector($delta['vector'])
                            : [],
                        'op' => $deltaOp,
                        'subscription_id' => $deltaSubId,
                        'payload' => is_array($delta['payload'] ?? null) ? $delta['payload'] : [],
                    ];
                }
            }
        }

        if ($subscriptionId === null && !$hasDeltas) {
            $errors[] = 'Either subscription_id or a non-empty deltas list must be provided.';
        }

        $nodeId = 'node-primary';
        if (array_key_exists('node_id', $payload) && $payload['node_id'] !== null) {
            if (!is_string($payload['node_id']) || trim($payload['node_id']) === '') {
                $errors[] = 'node_id must be a non-empty string when provided.';
            } else {
                $nodeId = trim($payload['node_id']);
            }
        }

        $dunningPolicy = [];
        if (array_key_exists('dunning_policy', $payload) && $payload['dunning_policy'] !== null) {
            if (!is_array($payload['dunning_policy'])) {
                $errors[] = 'dunning_policy must be an object.';
            } else {
                $dunningPolicy = $payload['dunning_policy'];
            }
        }

        $baseState = [];
        if (array_key_exists('base_state', $payload) && $payload['base_state'] !== null) {
            if (!is_array($payload['base_state'])) {
                $errors[] = 'base_state must be an object.';
            } else {
                $baseState = $payload['base_state'];
            }
        }

        $subscription = [];
        if (array_key_exists('subscription', $payload) && $payload['subscription'] !== null) {
            if (!is_array($payload['subscription'])) {
                $errors[] = 'subscription must be an object.';
            } else {
                $subscription = $payload['subscription'];
            }
        }

        $maxRetainedDeltas = SnapshotCompactor::DEFAULT_MAX_DELTAS;
        if (array_key_exists('max_retained_deltas', $payload) && $payload['max_retained_deltas'] !== null) {
            if (!is_int($payload['max_retained_deltas']) || $payload['max_retained_deltas'] < 0) {
                $errors[] = 'max_retained_deltas must be a non-negative integer.';
            } else {
                $maxRetainedDeltas = $payload['max_retained_deltas'];
            }
        }

        $metadata = [];
        if (array_key_exists('metadata', $payload) && $payload['metadata'] !== null) {
            if (!is_array($payload['metadata'])) {
                $errors[] = 'metadata must be an object or null.';
            } else {
                $metadata = $payload['metadata'];
            }
        }

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => [
                'schema_version' => $schemaVersion,
                'subscription_id' => $subscriptionId,
                'node_id' => $nodeId,
                'deltas' => $deltas,
                'base_state' => $baseState,
                'subscription' => $subscription,
                'dunning_policy' => $dunningPolicy,
                'max_retained_deltas' => $maxRetainedDeltas,
                'metadata' => $metadata,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     valid: bool,
     *     errors: list<string>,
     *     normalized: array<string, mixed>
     * }
     */
    public function validateTransitionPayload(array $payload): array
    {
        $errors = [];

        $schemaVersion = self::SCHEMA_VERSION;
        if (array_key_exists('schema_version', $payload) && $payload['schema_version'] !== null) {
            if (!is_string($payload['schema_version']) || $payload['schema_version'] !== self::SCHEMA_VERSION) {
                $errors[] = sprintf('schema_version must equal "%s".', self::SCHEMA_VERSION);
            } else {
                $schemaVersion = $payload['schema_version'];
            }
        }

        $rawTarget = $payload['target_status'] ?? $payload['target_state'] ?? null;
        $targetStatus = '';
        if (!is_string($rawTarget) || trim($rawTarget) === '') {
            $errors[] = 'target_status (or target_state) is required.';
        } else {
            $targetStatus = strtoupper(trim($rawTarget));
            if (!in_array($targetStatus, self::VALID_STATUSES, true)) {
                $errors[] = sprintf('target_status "%s" is not a valid execution status.', $targetStatus);
            }
        }

        $rawReason = $payload['reason'] ?? $payload['checkpoint_note'] ?? null;
        $reason = '';
        if ($rawReason !== null && !is_string($rawReason)) {
            $errors[] = 'reason (or checkpoint_note) must be a string.';
        } elseif (is_string($rawReason)) {
            $reason = trim($rawReason);
        }

        $metadata = [];
        if (array_key_exists('metadata', $payload) && $payload['metadata'] !== null) {
            if (!is_array($payload['metadata'])) {
                $errors[] = 'metadata must be an object or null.';
            } else {
                $metadata = $payload['metadata'];
            }
        }

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => [
                'schema_version' => $schemaVersion,
                'target_status' => $targetStatus,
                'reason' => $reason,
                'metadata' => $metadata,
            ],
        ];
    }

    /**
     * @param array<string|int, mixed> $data
     */
    public function canonicalJson(array $data): string
    {
        $canonical = $this->canonicalizeValue($data);

        return json_encode(
            $canonical,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }

    /**
     * @param array<string, mixed> $normalizedPayload
     */
    public function requestFingerprint(array $normalizedPayload): string
    {
        return hash('sha256', $this->canonicalJson($normalizedPayload));
    }

    /**
     * @param array<string, mixed> $dataPayload
     * @return array<string, mixed>
     */
    public function buildEventEnvelope(
        string $executionId,
        string $tenantId,
        string $correlationId,
        string $status,
        string $auditChecksum,
        int $sequence,
        array $dataPayload,
        bool $degradedFallback = false
    ): array {
        $enrichedData = array_merge($dataPayload, [
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'execution_id' => $executionId,
            'tenant_id' => $tenantId,
            'correlation_id' => $correlationId,
            'status' => $status,
            'audit_checksum' => $auditChecksum,
            'sequence' => $sequence,
            'degraded_fallback' => $degradedFallback,
            'degraded_fallback_used' => $degradedFallback,
        ]);

        return [
            'specversion' => '1.0',
            'id' => sprintf('%s:%d', $executionId, $sequence),
            'type' => self::EVENT_TYPE,
            'source' => self::EVENT_SOURCE,
            'subject' => $executionId,
            'time' => gmdate('c'),
            'datacontenttype' => 'application/json',
            'schemaversion' => self::SCHEMA_VERSION,
            'featureid' => self::FEATURE_ID,
            'canonicalowner' => self::CANONICAL_OWNER,
            'tenantid' => $tenantId,
            'correlationid' => $correlationId,
            'sequence' => $sequence,
            'status' => $status,
            'auditchecksum' => $auditChecksum,
            'degradedfallback' => $degradedFallback,
            'data' => $enrichedData,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function loadJsonSchema(): array
    {
        $path = __DIR__ . '/recurring_subscription_usage_dunning_schema.json';
        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new DomainException(
                'Unable to read recurring subscription usage dunning JSON schema.',
                'SCHEMA_LOAD_FAILED',
                500
            );
        }

        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new DomainException(
                'Decoded JSON schema is not a valid object.',
                'SCHEMA_INVALID',
                500
            );
        }

        return $decoded;
    }

    private function canonicalizeValue(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $list = [];
            foreach ($value as $item) {
                $list[] = $this->canonicalizeValue($item);
            }

            return $list;
        }

        ksort($value, SORT_STRING);
        $sorted = [];
        foreach ($value as $key => $item) {
            $sorted[(string) $key] = $this->canonicalizeValue($item);
        }

        return $sorted;
    }
}
