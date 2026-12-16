<?php

declare(strict_types=1);

namespace Core\Recurring;

use Throwable;

final class RecurringSubscriptionUsageDunningService
{
    /** @var list<string> */
    private const TERMINAL_STATUSES = [
        'CANCELLED',
        'ARCHIVED',
    ];

    private RecurringSubscriptionUsageDunningSchema $schema;

    private DeltaReconciler $reconciler;

    private SnapshotCompactor $compactor;

    private DunningPolicyEngine $dunningEngine;

    private ChecksumChain $checksumChain;

    private TelemetryRingBuffer $telemetryBuffer;

    private FeatureFlags $featureFlags;

    public function __construct(
        ?RecurringSubscriptionUsageDunningSchema $schema = null,
        ?DeltaReconciler $reconciler = null,
        ?SnapshotCompactor $compactor = null,
        ?DunningPolicyEngine $dunningEngine = null,
        ?ChecksumChain $checksumChain = null,
        ?TelemetryRingBuffer $telemetryBuffer = null,
        ?FeatureFlags $featureFlags = null
    ) {
        $this->schema = $schema ?? new RecurringSubscriptionUsageDunningSchema();
        $this->reconciler = $reconciler ?? new DeltaReconciler();
        $this->compactor = $compactor ?? new SnapshotCompactor();
        $this->dunningEngine = $dunningEngine ?? new DunningPolicyEngine();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->telemetryBuffer = $telemetryBuffer ?? new TelemetryRingBuffer();
        $this->featureFlags = $featureFlags ?? new FeatureFlags();
    }

    /**
     * @param array<string, mixed> $payload
     * @param (callable(array<string, mixed>): array<string, mixed>)|null $sidecarDispatcher
     * @return array{
     *     schema_version: string,
     *     status: string,
     *     request_fingerprint: string,
     *     previous_checksum: string,
     *     audit_checksum: string,
     *     degraded_fallback_used: bool,
     *     error_envelope: ?array<string, mixed>,
     *     payload: array{
     *         normalized_request: array<string, mixed>,
     *         lamport_clock: int,
     *         vector_clock: array<string, int>,
     *         snapshot: array<string, mixed>,
     *         dunning_decision: array<string, mixed>,
     *         compaction: array<string, mixed>,
     *         delta_log: list<array<string, mixed>>,
     *         sync_metrics: array<string, mixed>,
     *         checkpoints: list<array<string, mixed>>,
     *         offline_fallback: array<string, mixed>
     *     }
     * }
     */
    public function executeSync(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        string $correlationId,
        ?callable $sidecarDispatcher = null
    ): array {
        $startedAt = microtime(true);

        if (!$this->featureFlags->isEnabled('r20_f03_enabled')) {
            throw new DomainException(
                'Recurring subscription and usage dunning feature is disabled.',
                'FEATURE_DISABLED',
                503,
                ['feature_id' => RecurringSubscriptionUsageDunningSchema::FEATURE_ID],
                true
            );
        }

        $normalizedTenantId = trim($tenantId);
        $normalizedIdempotencyKey = trim($idempotencyKey);
        $normalizedCorrelationId = trim($correlationId);

        if ($normalizedTenantId === '' || $normalizedIdempotencyKey === '' || $normalizedCorrelationId === '') {
            throw new DomainException(
                'tenant_id, idempotency_key, and correlation_id must be non-empty strings.',
                'INVALID_EXECUTION_CONTEXT',
                422
            );
        }

        $validation = $this->schema->validateExecutePayload($payload);
        if (!$validation['valid']) {
            throw new DomainException(
                'Execute payload validation failed.',
                'VALIDATION_ERROR',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalized = $validation['normalized'];
        $requestFingerprint = $this->schema->requestFingerprint($normalized);

        /** @var list<array<string, mixed>> $deltas */
        $deltas = is_array($normalized['deltas'] ?? null) ? $normalized['deltas'] : [];
        /** @var array<string, mixed> $baseState */
        $baseState = is_array($normalized['base_state'] ?? null) ? $normalized['base_state'] : [];
        /** @var array<string, mixed> $subscriptionInput */
        $subscriptionInput = is_array($normalized['subscription'] ?? null) ? $normalized['subscription'] : [];
        /** @var array<string, mixed> $dunningPolicy */
        $dunningPolicy = is_array($normalized['dunning_policy'] ?? null) ? $normalized['dunning_policy'] : [];

        $subscriptionId = is_string($normalized['subscription_id'] ?? null)
            ? $normalized['subscription_id']
            : null;
        $nodeId = is_string($normalized['node_id'] ?? null) ? $normalized['node_id'] : 'node-primary';
        $maxRetainedDeltas = is_int($normalized['max_retained_deltas'] ?? null)
            ? $normalized['max_retained_deltas']
            : SnapshotCompactor::DEFAULT_MAX_DELTAS;

        if ($deltas === [] && $subscriptionId !== null) {
            $baseVector = is_array($baseState['vector'] ?? null)
                ? LamportVectorClock::normalizeVector($baseState['vector'])
                : [];
            $baseLamport = max(0, (int) ($baseState['lamport'] ?? 0));
            $ticked = LamportVectorClock::tick($baseVector, $nodeId, $baseLamport);

            $deltas = [[
                'delta_id' => 'delta-' . substr($requestFingerprint, 0, 16),
                'node_id' => $nodeId,
                'lamport' => $ticked['lamport'],
                'vector' => $ticked['vector'],
                'op' => DeltaReconciler::OP_UPSERT_SUBSCRIPTION,
                'subscription_id' => $subscriptionId,
                'payload' => $subscriptionInput,
            ]];
        }

        $reconciled = $this->reconciler->reconcile($baseState, $deltas);

        $primarySub = $this->resolvePrimarySubscription(
            $reconciled['state'],
            $subscriptionId,
            $subscriptionInput
        );

        $dunningDecision = $this->featureFlags->isEnabled('r20_f03_dunning_automation')
            ? $this->dunningEngine->evaluate($primarySub, $dunningPolicy)
            : [
                'dunning_stage' => DunningPolicyEngine::STAGE_GRACE_PERIOD,
                'next_retry_at_offset_hours' => 0,
                'action' => 'DUNNING_AUTOMATION_DISABLED',
                'overage_amount' => '0.00',
                'should_notify' => false,
                'bank_rule_matched' => false,
            ];

        $compaction = $this->featureFlags->isEnabled('r20_f03_snapshot_compaction')
            ? $this->compactor->compact($reconciled['state'], $reconciled['delta_log'], $maxRetainedDeltas)
            : [
                'compacted' => false,
                'retained_deltas' => $reconciled['delta_log'],
                'compacted_count' => 0,
                'compacted_up_to_lamport' => 0,
                'snapshot_digest' => hash('sha256', $this->schema->canonicalJson($reconciled['state'])),
            ];

        /** @var list<array<string, mixed>> $checkpoints */
        $checkpoints = [];
        $prevChecksum = ChecksumChain::GENESIS_CHECKSUM;

        $validatedPayload = [
            'request_fingerprint' => $requestFingerprint,
            'delta_count' => count($deltas),
        ];
        $validatedChecksum = $this->checksumChain->compute(
            $prevChecksum,
            $normalizedTenantId,
            $normalizedIdempotencyKey,
            'VALIDATED',
            $validatedPayload
        );
        $checkpoints[] = [
            'status' => 'VALIDATED',
            'previous_checksum' => $prevChecksum,
            'checksum' => $validatedChecksum,
            'payload' => $validatedPayload,
        ];
        $prevChecksum = $validatedChecksum;

        $syncCheckpointPayload = [
            'lamport_clock' => $reconciled['lamport'],
            'vector_clock' => $reconciled['vector'],
            'conflicts_resolved' => $reconciled['conflicts_resolved'],
            'snapshot_digest' => $compaction['snapshot_digest'],
            'dunning_stage' => $dunningDecision['dunning_stage'],
        ];
        $syncChecksum = $this->checksumChain->compute(
            $prevChecksum,
            $normalizedTenantId,
            $normalizedIdempotencyKey,
            'SYNCHRONIZED',
            $syncCheckpointPayload
        );
        $checkpoints[] = [
            'status' => 'SYNCHRONIZED',
            'previous_checksum' => $prevChecksum,
            'checksum' => $syncChecksum,
            'payload' => $syncCheckpointPayload,
        ];
        $lastPreviousChecksum = $prevChecksum;
        $lastChecksum = $syncChecksum;
        $prevChecksum = $syncChecksum;

        if ($compaction['compacted']) {
            $compactCheckpointPayload = [
                'compacted_count' => $compaction['compacted_count'],
                'compacted_up_to_lamport' => $compaction['compacted_up_to_lamport'],
                'snapshot_digest' => $compaction['snapshot_digest'],
            ];
            $compactChecksum = $this->checksumChain->compute(
                $prevChecksum,
                $normalizedTenantId,
                $normalizedIdempotencyKey,
                'COMPACTED',
                $compactCheckpointPayload
            );
            $checkpoints[] = [
                'status' => 'COMPACTED',
                'previous_checksum' => $prevChecksum,
                'checksum' => $compactChecksum,
                'payload' => $compactCheckpointPayload,
            ];
            $lastPreviousChecksum = $prevChecksum;
            $lastChecksum = $compactChecksum;
            $prevChecksum = $compactChecksum;
        }

        $finalStatus = 'SYNCHRONIZED';
        $degradedFallbackUsed = false;
        /** @var ?array<string, mixed> $errorEnvelope */
        $errorEnvelope = null;
        $offlineFallback = [
            'activated' => false,
            'reason' => null,
            'local_reconciled' => true,
            'fallback_latency_ms' => 0.0,
        ];

        if ($sidecarDispatcher !== null) {
            $dispatchStartedAt = microtime(true);
            $dispatchPayload = [
                'tenant_id' => $normalizedTenantId,
                'idempotency_key' => $normalizedIdempotencyKey,
                'correlation_id' => $normalizedCorrelationId,
                'lamport_clock' => $reconciled['lamport'],
                'vector_clock' => $reconciled['vector'],
                'snapshot' => $reconciled['state'],
                'snapshot_digest' => $compaction['snapshot_digest'],
                'dunning_decision' => $dunningDecision,
                'deltas' => $reconciled['applied_deltas'],
            ];

            try {
                $sidecarResult = $sidecarDispatcher($dispatchPayload);
                $sidecarFailed = ($sidecarResult['ok'] ?? true) === false
                    || ($sidecarResult['degraded'] ?? false) === true
                    || ($sidecarResult['degraded_fallback_used'] ?? false) === true
                    || isset($sidecarResult['error_envelope']);

                if ($sidecarFailed) {
                    $adapterError = is_array($sidecarResult['error_envelope'] ?? null)
                        ? $sidecarResult['error_envelope']
                        : [
                            'error_code' => (string) ($sidecarResult['error_code'] ?? 'SIDECAR_DISPATCH_FAILED'),
                            'message' => (string) ($sidecarResult['message'] ?? 'Sidecar synchronization failed.'),
                            'http_status' => (int) ($sidecarResult['http_status'] ?? 503),
                            'retryable' => (bool) ($sidecarResult['retryable'] ?? true),
                            'correlation_id' => $normalizedCorrelationId,
                            'details' => is_array($sidecarResult['details'] ?? null) ? $sidecarResult['details'] : [],
                        ];

                    if (!$this->featureFlags->isEnabled('r20_f03_offline_fallback')) {
                        throw new DomainException(
                            (string) ($adapterError['message'] ?? 'Sidecar synchronization failed.'),
                            (string) ($adapterError['error_code'] ?? $adapterError['code'] ?? 'SIDECAR_DISPATCH_FAILED'),
                            (int) ($adapterError['http_status'] ?? 503),
                            is_array($adapterError['details'] ?? null) ? $adapterError['details'] : [],
                            (bool) ($adapterError['retryable'] ?? true)
                        );
                    }

                    $degradedFallbackUsed = true;
                    $errorEnvelope = $adapterError;
                    $finalStatus = 'DEGRADED_FALLBACK';
                    $fallbackMs = round((microtime(true) - $dispatchStartedAt) * 1000.0, 4);
                    $offlineFallback = [
                        'activated' => true,
                        'reason' => (string) ($adapterError['error_code'] ?? $adapterError['code'] ?? 'SIDECAR_DISPATCH_FAILED'),
                        'local_reconciled' => true,
                        'fallback_latency_ms' => $fallbackMs,
                    ];
                } elseif (
                    is_string($sidecarResult['status'] ?? null)
                    && in_array(strtoupper($sidecarResult['status']), RecurringSubscriptionUsageDunningSchema::VALID_STATUSES, true)
                ) {
                    $finalStatus = strtoupper($sidecarResult['status']);
                }
            } catch (DomainException $e) {
                $errCode = $e->getErrorCode();
                $isSecurityOrConfigBoundary = !$e->isRetryable()
                    || str_starts_with($errCode, 'SSRF_')
                    || in_array($errCode, ['INVALID_MTLS_CONFIG', 'MTLS_FILE_UNREADABLE', 'INVALID_SIDECAR_ENDPOINT'], true);
                if ($isSecurityOrConfigBoundary || !$this->featureFlags->isEnabled('r20_f03_offline_fallback')) {
                    throw $e;
                }

                $degradedFallbackUsed = true;
                $errorEnvelope = $e->toErrorEnvelope($normalizedCorrelationId);
                $finalStatus = 'DEGRADED_FALLBACK';
                $fallbackMs = round((microtime(true) - $dispatchStartedAt) * 1000.0, 4);
                $offlineFallback = [
                    'activated' => true,
                    'reason' => $e->getErrorCode(),
                    'local_reconciled' => true,
                    'fallback_latency_ms' => $fallbackMs,
                ];
            } catch (Throwable $e) {
                if (!$this->featureFlags->isEnabled('r20_f03_offline_fallback')) {
                    throw new DomainException(
                        'Sidecar synchronization unavailable.',
                        'SIDECAR_UNAVAILABLE',
                        503,
                        ['exception' => $e->getMessage()],
                        true,
                        $e
                    );
                }

                $degradedFallbackUsed = true;
                $errorEnvelope = [
                    'error_code' => 'SIDECAR_UNAVAILABLE',
                    'message' => $e->getMessage() !== '' ? $e->getMessage() : 'Sidecar synchronization unavailable.',
                    'http_status' => 503,
                    'retryable' => true,
                    'correlation_id' => $normalizedCorrelationId,
                    'details' => [],
                ];
                $finalStatus = 'DEGRADED_FALLBACK';
                $fallbackMs = round((microtime(true) - $dispatchStartedAt) * 1000.0, 4);
                $offlineFallback = [
                    'activated' => true,
                    'reason' => 'SIDECAR_UNAVAILABLE',
                    'local_reconciled' => true,
                    'fallback_latency_ms' => $fallbackMs,
                ];
            }
        }

        if ($degradedFallbackUsed || ($finalStatus !== 'SYNCHRONIZED' && $finalStatus !== 'COMPACTED')) {
            $finalCheckpointPayload = [
                'snapshot_digest' => $compaction['snapshot_digest'],
                'dunning_stage' => $dunningDecision['dunning_stage'],
                'degraded_fallback_used' => $degradedFallbackUsed,
                'fallback_reason' => $offlineFallback['reason'],
            ];
            $finalChecksum = $this->checksumChain->compute(
                $prevChecksum,
                $normalizedTenantId,
                $normalizedIdempotencyKey,
                $finalStatus,
                $finalCheckpointPayload
            );
            $checkpoints[] = [
                'status' => $finalStatus,
                'previous_checksum' => $prevChecksum,
                'checksum' => $finalChecksum,
                'payload' => $finalCheckpointPayload,
            ];
            $lastPreviousChecksum = $prevChecksum;
            $lastChecksum = $finalChecksum;
        }

        $durationMs = round((microtime(true) - $startedAt) * 1000.0, 4);

        if ($this->featureFlags->isEnabled('r20_f03_otel_spans')) {
            $this->telemetryBuffer->recordSpan(
                'r20_f03.execute_sync',
                $normalizedCorrelationId,
                $normalizedTenantId,
                $durationMs,
                $degradedFallbackUsed ? 'DEGRADED' : 'OK',
                [
                    'status' => $finalStatus,
                    'lamport_clock' => $reconciled['lamport'],
                    'applied_deltas' => count($reconciled['applied_deltas']),
                    'conflicts_resolved' => $reconciled['conflicts_resolved'],
                    'compacted' => $compaction['compacted'],
                    'dunning_stage' => $dunningDecision['dunning_stage'],
                ]
            );
        }

        return [
            'schema_version' => RecurringSubscriptionUsageDunningSchema::SCHEMA_VERSION,
            'status' => $finalStatus,
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $lastPreviousChecksum,
            'audit_checksum' => $lastChecksum,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'error_envelope' => $errorEnvelope,
            'payload' => [
                'normalized_request' => $normalized,
                'lamport_clock' => $reconciled['lamport'],
                'vector_clock' => $reconciled['vector'],
                'snapshot' => $reconciled['state'],
                'dunning_decision' => $dunningDecision,
                'compaction' => $compaction,
                'delta_log' => $compaction['retained_deltas'],
                'sync_metrics' => [
                    'applied_delta_count' => count($reconciled['applied_deltas']),
                    'conflicts_resolved' => $reconciled['conflicts_resolved'],
                    'compacted_count' => $compaction['compacted_count'],
                    'retained_delta_count' => count($compaction['retained_deltas']),
                    'duration_ms' => $durationMs,
                ],
                'checkpoints' => $checkpoints,
                'offline_fallback' => $offlineFallback,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $currentPayload
     * @param array<string, mixed> $transitionPayload
     * @return array{
     *     schema_version: string,
     *     previous_status: string,
     *     status: string,
     *     previous_checksum: string,
     *     audit_checksum: string,
     *     reason: string,
     *     payload: array<string, mixed>
     * }
     */
    public function computeTransition(
        string $tenantId,
        string $idempotencyKey,
        string $currentStatus,
        string $currentChecksum,
        array $currentPayload,
        array $transitionPayload,
        string $correlationId
    ): array {
        $startedAt = microtime(true);

        $normalizedCurrentStatus = strtoupper(trim($currentStatus));
        if (!in_array($normalizedCurrentStatus, RecurringSubscriptionUsageDunningSchema::VALID_STATUSES, true)) {
            throw new DomainException(
                sprintf('Current status "%s" is invalid.', $normalizedCurrentStatus),
                'INVALID_CURRENT_STATUS',
                422
            );
        }

        $validation = $this->schema->validateTransitionPayload($transitionPayload);
        if (!$validation['valid']) {
            throw new DomainException(
                'Transition payload validation failed.',
                'VALIDATION_ERROR',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalized = $validation['normalized'];
        $targetStatus = (string) $normalized['target_status'];
        $reason = (string) $normalized['reason'];
        /** @var array<string, mixed> $metadata */
        $metadata = is_array($normalized['metadata'] ?? null) ? $normalized['metadata'] : [];

        if (
            in_array($normalizedCurrentStatus, self::TERMINAL_STATUSES, true)
            && $targetStatus !== $normalizedCurrentStatus
        ) {
            throw new DomainException(
                sprintf('Cannot transition from terminal status "%s" to "%s".', $normalizedCurrentStatus, $targetStatus),
                'INVALID_STATE_TRANSITION',
                409
            );
        }

        $currentLamport = max(0, (int) ($currentPayload['lamport_clock'] ?? 0));
        $nextLamport = $currentLamport + 1;

        $checkpointData = [
            'from_status' => $normalizedCurrentStatus,
            'to_status' => $targetStatus,
            'reason' => $reason,
            'lamport_clock' => $nextLamport,
            'metadata' => $metadata,
        ];

        $newChecksum = $this->checksumChain->compute(
            $currentChecksum,
            $tenantId,
            $idempotencyKey,
            $targetStatus,
            $checkpointData
        );

        $checkpoints = is_array($currentPayload['checkpoints'] ?? null)
            ? $currentPayload['checkpoints']
            : [];
        $checkpoints[] = [
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'checksum' => $newChecksum,
            'payload' => $checkpointData,
        ];

        $updatedPayload = $currentPayload;
        $updatedPayload['lamport_clock'] = $nextLamport;
        $updatedPayload['checkpoints'] = $checkpoints;
        $updatedPayload['last_transition'] = [
            'from_status' => $normalizedCurrentStatus,
            'to_status' => $targetStatus,
            'reason' => $reason,
            'correlation_id' => $correlationId,
            'metadata' => $metadata,
        ];

        $durationMs = round((microtime(true) - $startedAt) * 1000.0, 4);
        if ($this->featureFlags->isEnabled('r20_f03_otel_spans')) {
            $this->telemetryBuffer->recordSpan(
                'r20_f03.compute_transition',
                $correlationId,
                $tenantId,
                $durationMs,
                'OK',
                [
                    'from_status' => $normalizedCurrentStatus,
                    'to_status' => $targetStatus,
                    'lamport_clock' => $nextLamport,
                ]
            );
        }

        return [
            'schema_version' => RecurringSubscriptionUsageDunningSchema::SCHEMA_VERSION,
            'previous_status' => $normalizedCurrentStatus,
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'audit_checksum' => $newChecksum,
            'reason' => $reason,
            'payload' => $updatedPayload,
        ];
    }

    /**
     * @param array<string, mixed> $persistedPayload
     * @return list<array{id: string, event: string, data: array<string, mixed>}>
     */
    public function buildSseFrames(
        string $executionId,
        string $tenantId,
        string $correlationId,
        array $persistedPayload,
        string $status,
        string $auditChecksum,
        bool $degradedFallback = false,
        int $sinceLamport = 0
    ): array {
        if (!$this->featureFlags->isEnabled('r20_f03_sse_streaming')) {
            return [];
        }

        /** @var list<array<string, mixed>> $deltaLog */
        $deltaLog = is_array($persistedPayload['delta_log'] ?? null)
            ? $persistedPayload['delta_log']
            : [];

        $deltasSince = $this->reconciler->extractDeltasSince($deltaLog, $sinceLamport);

        $frames = [];
        $sequence = 1;

        foreach ($deltasSince as $delta) {
            $envelope = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $correlationId,
                $status,
                $auditChecksum,
                $sequence,
                [
                    'frame_type' => 'delta',
                    'delta' => $delta,
                ],
                $degradedFallback
            );

            $frames[] = [
                'id' => (string) $envelope['id'],
                'event' => 'delta',
                'data' => $envelope,
            ];
            $sequence++;
        }

        $compaction = is_array($persistedPayload['compaction'] ?? null)
            ? $persistedPayload['compaction']
            : [];

        $summaryEnvelope = $this->schema->buildEventEnvelope(
            $executionId,
            $tenantId,
            $correlationId,
            $status,
            $auditChecksum,
            $sequence,
            [
                'frame_type' => 'snapshot',
                'lamport_clock' => (int) ($persistedPayload['lamport_clock'] ?? 0),
                'vector_clock' => is_array($persistedPayload['vector_clock'] ?? null)
                    ? $persistedPayload['vector_clock']
                    : [],
                'dunning_decision' => is_array($persistedPayload['dunning_decision'] ?? null)
                    ? $persistedPayload['dunning_decision']
                    : [],
                'snapshot_digest' => (string) ($compaction['snapshot_digest'] ?? ''),
                'deltas_streamed' => count($deltasSince),
            ],
            $degradedFallback
        );

        $frames[] = [
            'id' => (string) $summaryEnvelope['id'],
            'event' => 'snapshot',
            'data' => $summaryEnvelope,
        ];

        return $frames;
    }

    public function getSchema(): RecurringSubscriptionUsageDunningSchema
    {
        return $this->schema;
    }

    public function getReconciler(): DeltaReconciler
    {
        return $this->reconciler;
    }

    public function getCompactor(): SnapshotCompactor
    {
        return $this->compactor;
    }

    public function getDunningEngine(): DunningPolicyEngine
    {
        return $this->dunningEngine;
    }

    public function getTelemetryBuffer(): TelemetryRingBuffer
    {
        return $this->telemetryBuffer;
    }

    public function getFeatureFlags(): FeatureFlags
    {
        return $this->featureFlags;
    }

    /**
     * @param array<string, mixed> $reconciledState
     * @param array<string, mixed> $fallbackInput
     * @return array<string, mixed>
     */
    private function resolvePrimarySubscription(
        array $reconciledState,
        ?string $subscriptionId,
        array $fallbackInput
    ): array {
        $subscriptions = is_array($reconciledState['subscriptions'] ?? null)
            ? $reconciledState['subscriptions']
            : [];
        $usageCounters = is_array($reconciledState['usage_counters'] ?? null)
            ? $reconciledState['usage_counters']
            : [];

        $selected = $fallbackInput;
        $selectedId = $subscriptionId;

        if ($subscriptionId !== null && isset($subscriptions[$subscriptionId]) && is_array($subscriptions[$subscriptionId])) {
            $selected = array_merge($fallbackInput, $subscriptions[$subscriptionId]);
        } elseif ($subscriptions !== []) {
            $firstKey = array_key_first($subscriptions);
            if (is_string($firstKey) && is_array($subscriptions[$firstKey])) {
                $selectedId = $firstKey;
                $selected = array_merge($fallbackInput, $subscriptions[$firstKey]);
            }
        }

        if ($selectedId !== null && isset($usageCounters[$selectedId]) && is_string($usageCounters[$selectedId])) {
            $selected['usage_units'] = $usageCounters[$selectedId];
        }

        return $selected;
    }
}
