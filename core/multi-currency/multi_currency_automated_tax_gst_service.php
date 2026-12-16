<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Core orchestration service for Feature R20-F02 (Multi-Currency & Automated Tax/GST).
 */
final class MultiCurrencyAutomatedTaxGstService
{
    /** @var array<string, list<string>> */
    public const ALLOWED_TRANSITIONS = [
        'QUEUED' => ['VALIDATED', 'FAILED', 'CANCELLED'],
        'VALIDATED' => ['TRANSFORMING', 'FAILED', 'CANCELLED'],
        'TRANSFORMING' => ['CHECKPOINTED', 'DEGRADED_FALLBACK', 'FAILED', 'CANCELLED'],
        'CHECKPOINTED' => ['COMPLETED', 'SETTLED', 'DEGRADED_FALLBACK', 'FAILED', 'CANCELLED'],
        'DEGRADED_FALLBACK' => ['COMPLETED', 'SETTLED', 'FAILED', 'CANCELLED'],
        'COMPLETED' => ['SETTLED', 'ARCHIVED', 'DEGRADED_FALLBACK'],
        'SETTLED' => ['ARCHIVED', 'CANCELLED'],
        'ARCHIVED' => [],
        'FAILED' => [],
        'CANCELLED' => [],
    ];

    private MultiCurrencyAutomatedTaxGstSchema $schema;

    private FxAndTaxEngine $fxAndTaxEngine;

    private ZeroCopyBatchPipeline $batchPipeline;

    private DeterministicMemoCache $cache;

    private ChecksumChain $checksumChain;

    private TelemetryRingBuffer $telemetryBuffer;

    private FeatureFlags $featureFlags;

    public function __construct(
        ?MultiCurrencyAutomatedTaxGstSchema $schema = null,
        ?FxAndTaxEngine $fxAndTaxEngine = null,
        ?ZeroCopyBatchPipeline $batchPipeline = null,
        ?DeterministicMemoCache $cache = null,
        ?ChecksumChain $checksumChain = null,
        ?TelemetryRingBuffer $telemetryBuffer = null,
        ?FeatureFlags $featureFlags = null
    ) {
        $this->schema = $schema ?? new MultiCurrencyAutomatedTaxGstSchema();
        $this->fxAndTaxEngine = $fxAndTaxEngine ?? new FxAndTaxEngine();
        $this->batchPipeline = $batchPipeline ?? new ZeroCopyBatchPipeline();
        $this->cache = $cache ?? new DeterministicMemoCache();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->telemetryBuffer = $telemetryBuffer ?? new TelemetryRingBuffer();
        $this->featureFlags = $featureFlags ?? new FeatureFlags();
    }

    /**
     * Executes the multi-currency FX & automated Tax/GST pipeline with checksum chaining and offline fallback.
     *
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
     *     payload: array<string, mixed>
     * }
     */
    public function executePipeline(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        string $correlationId,
        ?callable $sidecarDispatcher = null
    ): array {
        if (!$this->featureFlags->isEnabled('r20_f02_enabled')) {
            throw new DomainException(
                'Feature R20-F02 is currently disabled.',
                'FEATURE_DISABLED',
                503,
                ['feature_id' => MultiCurrencyAutomatedTaxGstSchema::FEATURE_ID],
                true
            );
        }

        $pipelineStart = microtime(true);

        $validateStart = microtime(true);
        $validation = $this->schema->validateExecutePayload($payload);
        if (!$validation['valid']) {
            $this->recordSpan(
                'r20_f02.validate',
                $correlationId,
                $tenantId,
                (microtime(true) - $validateStart) * 1000.0,
                'ERROR',
                ['error_count' => count($validation['errors'])]
            );

            throw new DomainException(
                'Execute payload validation failed.',
                'VALIDATION_ERROR',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalized = $validation['normalized'];
        $requestFingerprint = $this->schema->requestFingerprint($normalized);
        $this->recordSpan(
            'r20_f02.validate',
            $correlationId,
            $tenantId,
            (microtime(true) - $validateStart) * 1000.0,
            'OK',
            ['request_fingerprint' => $requestFingerprint]
        );

        /** @var list<array<string, mixed>> $lineItems */
        $lineItems = is_array($normalized['line_items'] ?? null) ? $normalized['line_items'] : [];
        $targetCurrency = (string) ($normalized['target_currency'] ?? 'USD');
        $targetMinorUnits = BcMathDecimal::minorUnitsForCurrency($targetCurrency);
        $taxRegime = (string) ($normalized['tax_regime'] ?? 'EXEMPT');
        $batchWindowSize = is_int($normalized['batch_window_size'] ?? null)
            ? $normalized['batch_window_size']
            : ZeroCopyBatchPipeline::DEFAULT_WINDOW_SIZE;

        $checkpoints = [];
        $currentChecksum = ChecksumChain::GENESIS_CHECKSUM;
        $previousChecksum = ChecksumChain::GENESIS_CHECKSUM;

        // Checkpoint 1: QUEUED
        $queuedStep = [
            'request_fingerprint' => $requestFingerprint,
            'line_count' => count($lineItems),
        ];
        $previousChecksum = $currentChecksum;
        $currentChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            'QUEUED',
            $queuedStep
        );
        $checkpoints[] = [
            'status' => 'QUEUED',
            'previous_checksum' => $previousChecksum,
            'checksum' => $currentChecksum,
            'payload' => $queuedStep,
        ];

        // Checkpoint 2: VALIDATED
        $validatedStep = [
            'target_currency' => $targetCurrency,
            'tax_regime' => $taxRegime,
            'line_count' => count($lineItems),
        ];
        $previousChecksum = $currentChecksum;
        $currentChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            'VALIDATED',
            $validatedStep
        );
        $checkpoints[] = [
            'status' => 'VALIDATED',
            'previous_checksum' => $previousChecksum,
            'checksum' => $currentChecksum,
            'payload' => $validatedStep,
        ];

        // Step 3: TRANSFORMING via zero-copy streaming pipeline
        $transformStart = microtime(true);
        $memoryCeiling = $this->featureFlags->isEnabled('r20_f02_adaptive_backpressure')
            ? ZeroCopyBatchPipeline::DEFAULT_MEMORY_SOFT_CEILING_BYTES
            : 0;
        $activeCache = $this->featureFlags->isEnabled('r20_f02_deterministic_cache')
            ? $this->cache
            : null;

        $context = [
            'source_currency' => $normalized['source_currency'] ?? $targetCurrency,
            'target_currency' => $targetCurrency,
            'tax_regime' => $taxRegime,
            'country_code' => $normalized['country_code'] ?? null,
            'state_code' => $normalized['state_code'] ?? null,
            'reverse_charge' => (bool) ($normalized['reverse_charge'] ?? false),
            'inter_state' => (bool) ($normalized['inter_state'] ?? false),
            'fx_rate_override' => $normalized['fx_rate_override'] ?? null,
            'peppol_scheme_id' => $normalized['peppol_scheme_id'] ?? null,
            'metadata' => is_array($normalized['metadata'] ?? null) ? $normalized['metadata'] : [],
            'validate_peppol_scheme' => $this->featureFlags->isEnabled('r20_f02_peppol_e002_validation'),
        ];

        $lineResults = [];
        $netTargetTotal = BcMathDecimal::normalize('0', $targetMinorUnits);
        $taxTargetTotal = BcMathDecimal::normalize('0', $targetMinorUnits);
        $grossTargetTotal = BcMathDecimal::normalize('0', $targetMinorUnits);
        $windowsProcessed = 0;
        $backpressureEvents = 0;
        $peakMemoryBytes = 0;

        foreach ($this->batchPipeline->streamWindows($lineItems, $batchWindowSize, $memoryCeiling) as $window) {
            $windowsProcessed++;
            if ($window['backpressure_throttled']) {
                $backpressureEvents++;
            }
            if ($window['memory_bytes'] > $peakMemoryBytes) {
                $peakMemoryBytes = $window['memory_bytes'];
            }

            foreach ($window['items'] as $lineItem) {
                $result = $this->fxAndTaxEngine->calculateLine($lineItem, $context, $activeCache);
                $lineResults[] = $result;
                $netTargetTotal = BcMathDecimal::add($netTargetTotal, $result['net_target'], $targetMinorUnits);
                $taxTargetTotal = BcMathDecimal::add($taxTargetTotal, $result['tax_target'], $targetMinorUnits);
                $grossTargetTotal = BcMathDecimal::add($grossTargetTotal, $result['gross_target'], $targetMinorUnits);
            }
        }

        $transformDurationMs = round((microtime(true) - $transformStart) * 1000.0, 3);
        $totals = [
            'currency' => $targetCurrency,
            'minor_units' => $targetMinorUnits,
            'net_target' => $netTargetTotal,
            'tax_target' => $taxTargetTotal,
            'gross_target' => $grossTargetTotal,
            'line_count' => count($lineResults),
        ];

        $pipelineMetrics = [
            'windows_processed' => $windowsProcessed,
            'total_lines' => count($lineResults),
            'backpressure_events' => $backpressureEvents,
            'peak_memory_bytes' => $peakMemoryBytes,
            'transform_duration_ms' => $transformDurationMs,
        ];

        $transformingStep = [
            'windows_processed' => $windowsProcessed,
            'total_lines' => count($lineResults),
            'totals' => $totals,
        ];
        $previousChecksum = $currentChecksum;
        $currentChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            'TRANSFORMING',
            $transformingStep
        );
        $checkpoints[] = [
            'status' => 'TRANSFORMING',
            'previous_checksum' => $previousChecksum,
            'checksum' => $currentChecksum,
            'payload' => $transformingStep,
        ];

        $this->recordSpan(
            'r20_f02.transform',
            $correlationId,
            $tenantId,
            $transformDurationMs,
            'OK',
            [
                'windows_processed' => $windowsProcessed,
                'total_lines' => count($lineResults),
                'backpressure_events' => $backpressureEvents,
            ]
        );

        // Step 4: Sidecar dispatch / deterministic offline fallback
        $degradedFallbackUsed = false;
        $errorEnvelope = null;
        $finalStatus = 'CHECKPOINTED';
        $offlineFallback = [
            'applied' => false,
            'mode' => 'local_deterministic',
        ];

        if ($sidecarDispatcher !== null) {
            $dispatchStart = microtime(true);
            $dispatchInput = [
                'tenant_id' => $tenantId,
                'idempotency_key' => $idempotencyKey,
                'correlation_id' => $correlationId,
                'request_fingerprint' => $requestFingerprint,
                'totals' => $totals,
                'line_count' => count($lineResults),
            ];

            try {
                $sidecarResponse = $sidecarDispatcher($dispatchInput);
            } catch (\Throwable $exception) {
                $sidecarResponse = [
                    'ok' => false,
                    'degraded_fallback_used' => true,
                    'error' => $exception->getMessage(),
                ];
            }

            $sidecarOk = ($sidecarResponse['ok'] ?? true) === true;
            $sidecarDegraded = ($sidecarResponse['degraded_fallback_used'] ?? false) === true;
            $dispatchDurationMs = round((microtime(true) - $dispatchStart) * 1000.0, 3);

            if (!$sidecarOk || $sidecarDegraded) {
                if (!$this->featureFlags->isEnabled('r20_f02_offline_fallback')) {
                    $this->recordSpan(
                        'r20_f02.sidecar_dispatch',
                        $correlationId,
                        $tenantId,
                        $dispatchDurationMs,
                        'ERROR',
                        ['offline_fallback_enabled' => false]
                    );

                    throw new DomainException(
                        'Sidecar provider unavailable and offline fallback is disabled.',
                        'OWN20_PROVIDER_UNAVAILABLE',
                        503,
                        ['correlation_id' => $correlationId],
                        true
                    );
                }

                $degradedFallbackUsed = true;
                $finalStatus = 'DEGRADED_FALLBACK';
                $adapterEnvelope = $sidecarResponse['error_envelope'] ?? null;
                $errorEnvelope = is_array($adapterEnvelope)
                    && isset($adapterEnvelope['code'], $adapterEnvelope['retryable'], $adapterEnvelope['degraded_fallback_used'], $adapterEnvelope['correlation_id'])
                    ? $adapterEnvelope
                    : [
                        'code' => 'OWN20_PROVIDER_UNAVAILABLE',
                        'retryable' => true,
                        'degraded_fallback_used' => true,
                        'correlation_id' => $correlationId,
                    ];
                $offlineFallback = [
                    'applied' => true,
                    'mode' => 'deterministic_local_bcmath',
                    'reason' => is_string($sidecarResponse['error'] ?? null)
                        ? $sidecarResponse['error']
                        : 'Sidecar provider unavailable.',
                    'fallback_latency_ms' => $dispatchDurationMs,
                ];

                $this->recordSpan(
                    'r20_f02.sidecar_dispatch',
                    $correlationId,
                    $tenantId,
                    $dispatchDurationMs,
                    'DEGRADED',
                    ['degraded_fallback_used' => true]
                );
            } else {
                $sidecarMode = ($sidecarResponse['dispatched'] ?? false) === true
                    ? 'sidecar_verified'
                    : (is_string($sidecarResponse['mode'] ?? null) ? $sidecarResponse['mode'] : 'standalone_l1');
                $offlineFallback = [
                    'applied' => false,
                    'mode' => $sidecarMode,
                    'sidecar_latency_ms' => $dispatchDurationMs,
                ];

                $this->recordSpan(
                    'r20_f02.sidecar_dispatch',
                    $correlationId,
                    $tenantId,
                    $dispatchDurationMs,
                    'OK',
                    ['degraded_fallback_used' => false]
                );
            }
        }

        $finalStep = [
            'degraded_fallback_used' => $degradedFallbackUsed,
            'totals' => $totals,
            'error_code' => $errorEnvelope['code'] ?? null,
        ];
        $previousChecksum = $currentChecksum;
        $currentChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            $finalStatus,
            $finalStep
        );
        $checkpoints[] = [
            'status' => $finalStatus,
            'previous_checksum' => $previousChecksum,
            'checksum' => $currentChecksum,
            'payload' => $finalStep,
        ];

        $totalDurationMs = round((microtime(true) - $pipelineStart) * 1000.0, 3);
        $pipelineMetrics['total_duration_ms'] = $totalDurationMs;

        $this->recordSpan(
            'r20_f02.execute',
            $correlationId,
            $tenantId,
            $totalDurationMs,
            $degradedFallbackUsed ? 'DEGRADED' : 'OK',
            [
                'status' => $finalStatus,
                'degraded_fallback_used' => $degradedFallbackUsed,
                'line_count' => count($lineResults),
            ]
        );

        return [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'status' => $finalStatus,
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $previousChecksum,
            'audit_checksum' => $currentChecksum,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'error_envelope' => $errorEnvelope,
            'payload' => [
                'normalized_request' => $normalized,
                'totals' => $totals,
                'line_results' => $lineResults,
                'pipeline_metrics' => $pipelineMetrics,
                'cache_stats' => $this->cache->stats(),
                'checkpoints' => $checkpoints,
                'offline_fallback' => $offlineFallback,
            ],
        ];
    }

    /**
     * Validates and computes a deterministic state transition with chained SHA-256 audit checksum.
     *
     * @param array<string, mixed> $currentPayload
     * @param array<string, mixed> $transitionPayload
     * @return array{
     *     schema_version: string,
     *     status: string,
     *     previous_status: string,
     *     previous_checksum: string,
     *     audit_checksum: string,
     *     degraded_fallback_used: bool,
     *     error_envelope: ?array<string, mixed>,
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
        $start = microtime(true);

        $validation = $this->schema->validateTransitionPayload($transitionPayload);
        if (!$validation['valid']) {
            throw new DomainException(
                'Transition payload validation failed.',
                'VALIDATION_ERROR',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalizedCurrentStatus = strtoupper(trim($currentStatus));
        $targetStatus = (string) $validation['normalized']['target_status'];
        $allowedTargets = self::ALLOWED_TRANSITIONS[$normalizedCurrentStatus] ?? [];

        if (!in_array($targetStatus, $allowedTargets, true)) {
            throw new DomainException(
                sprintf('Transition from %s to %s is not allowed.', $normalizedCurrentStatus, $targetStatus),
                'INVALID_STATE_TRANSITION',
                409,
                [
                    'current_status' => $normalizedCurrentStatus,
                    'target_status' => $targetStatus,
                    'allowed_targets' => $allowedTargets,
                ]
            );
        }

        $stepPayload = [
            'from_status' => $normalizedCurrentStatus,
            'to_status' => $targetStatus,
            'reason' => $validation['normalized']['reason'],
            'metadata' => $validation['normalized']['metadata'],
        ];

        $nextChecksum = $this->checksumChain->compute(
            $currentChecksum,
            $tenantId,
            $idempotencyKey,
            $targetStatus,
            $stepPayload
        );

        $updatedPayload = $currentPayload;
        $existingCheckpoints = is_array($updatedPayload['checkpoints'] ?? null)
            ? $updatedPayload['checkpoints']
            : [];
        $existingCheckpoints[] = [
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'checksum' => $nextChecksum,
            'payload' => $stepPayload,
        ];
        $updatedPayload['checkpoints'] = $existingCheckpoints;

        $degradedFallbackUsed = $targetStatus === 'DEGRADED_FALLBACK'
            || (bool) (($updatedPayload['offline_fallback']['applied'] ?? false));

        $errorEnvelope = $targetStatus === 'DEGRADED_FALLBACK'
            ? [
                'code' => 'OWN20_PROVIDER_UNAVAILABLE',
                'retryable' => true,
                'degraded_fallback_used' => true,
                'correlation_id' => $correlationId,
            ]
            : null;

        $this->recordSpan(
            'r20_f02.transition',
            $correlationId,
            $tenantId,
            (microtime(true) - $start) * 1000.0,
            $targetStatus === 'FAILED' ? 'ERROR' : 'OK',
            [
                'from_status' => $normalizedCurrentStatus,
                'to_status' => $targetStatus,
            ]
        );

        return [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'status' => $targetStatus,
            'previous_status' => $normalizedCurrentStatus,
            'previous_checksum' => $currentChecksum,
            'audit_checksum' => $nextChecksum,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'error_envelope' => $errorEnvelope,
            'payload' => $updatedPayload,
        ];
    }

    /**
     * Builds ordered Server-Sent Events (SSE) frames with CloudEvents 1.0 envelopes.
     *
     * @param array<string, mixed> $persistedPayload
     * @return list<array{
     *     id: string,
     *     event: string,
     *     data: array<string, mixed>,
     *     raw: string
     * }>
     */
    public function buildSseFrames(
        string $executionId,
        string $tenantId,
        string $correlationId,
        array $persistedPayload,
        string $status,
        string $auditChecksum,
        bool $degradedFallback = false
    ): array {
        if (!$this->featureFlags->isEnabled('r20_f02_sse_streaming')) {
            throw new DomainException(
                'SSE streaming is disabled by feature flag.',
                'SSE_STREAMING_DISABLED',
                503,
                ['flag' => 'r20_f02_sse_streaming'],
                true
            );
        }

        $frames = [];
        $checkpoints = is_array($persistedPayload['checkpoints'] ?? null)
            ? array_values($persistedPayload['checkpoints'])
            : [];

        if ($checkpoints === []) {
            $envelope = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $correlationId,
                $status,
                $auditChecksum,
                1,
                [
                    'totals' => is_array($persistedPayload['totals'] ?? null) ? $persistedPayload['totals'] : [],
                ],
                $degradedFallback
            );
            $frames[] = $this->formatSseFrame($executionId . ':1', 'r20_f02.checkpoint', $envelope);

            return $frames;
        }

        foreach ($checkpoints as $index => $checkpoint) {
            if (!is_array($checkpoint)) {
                continue;
            }
            $sequence = $index + 1;
            $checkpointStatus = is_string($checkpoint['status'] ?? null) ? $checkpoint['status'] : $status;
            $checkpointChecksum = is_string($checkpoint['checksum'] ?? null)
                ? $checkpoint['checksum']
                : $auditChecksum;
            $checkpointPayload = is_array($checkpoint['payload'] ?? null) ? $checkpoint['payload'] : [];
            $isDegraded = $degradedFallback || $checkpointStatus === 'DEGRADED_FALLBACK';

            $envelope = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $correlationId,
                $checkpointStatus,
                $checkpointChecksum,
                $sequence,
                [
                    'checkpoint' => $checkpointPayload,
                ],
                $isDegraded
            );

            $eventName = $sequence === count($checkpoints)
                ? 'r20_f02.terminal'
                : 'r20_f02.checkpoint';

            $frames[] = $this->formatSseFrame(
                $executionId . ':' . $sequence,
                $eventName,
                $envelope
            );
        }

        return $frames;
    }

    public function getSchema(): MultiCurrencyAutomatedTaxGstSchema
    {
        return $this->schema;
    }

    public function getCache(): DeterministicMemoCache
    {
        return $this->cache;
    }

    public function getTelemetryBuffer(): TelemetryRingBuffer
    {
        return $this->telemetryBuffer;
    }

    public function getFeatureFlags(): FeatureFlags
    {
        return $this->featureFlags;
    }

    public function getChecksumChain(): ChecksumChain
    {
        return $this->checksumChain;
    }

    public function getFxAndTaxEngine(): FxAndTaxEngine
    {
        return $this->fxAndTaxEngine;
    }

    /**
     * @param array<string, mixed> $attributes
     */
    private function recordSpan(
        string $name,
        string $correlationId,
        string $tenantId,
        float $durationMs,
        string $status,
        array $attributes = []
    ): void {
        if (!$this->featureFlags->isEnabled('r20_f02_otel_spans')) {
            return;
        }

        $this->telemetryBuffer->recordSpan(
            $name,
            $correlationId,
            $tenantId,
            $durationMs,
            $status,
            $attributes
        );
    }

    /**
     * @param array<string, mixed> $envelope
     * @return array{id: string, event: string, data: array<string, mixed>, raw: string}
     */
    private function formatSseFrame(string $frameId, string $eventName, array $envelope): array
    {
        $encoded = json_encode(
            $envelope,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        return [
            'id' => $frameId,
            'event' => $eventName,
            'data' => $envelope,
            'raw' => sprintf("id: %s\nevent: %s\ndata: %s\n\n", $frameId, $eventName, $encoded),
        ];
    }
}
