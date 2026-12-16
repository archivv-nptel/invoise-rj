<?php

declare(strict_types=1);

namespace Core\Ts;

class TsBillingMeteringSidecarApiService
{
    private TsBillingMeteringSidecarApiSchema $schema;
    private StateMachineCompiler $compiler;
    private ChecksumChain $checksumChain;
    private TelemetryRingBuffer $telemetryBuffer;
    private FeatureFlags $featureFlags;
    private TenantAuthorizer $authorizer;

    public function __construct(
        ?TsBillingMeteringSidecarApiSchema $schema = null,
        ?StateMachineCompiler $compiler = null,
        ?ChecksumChain $checksumChain = null,
        ?TelemetryRingBuffer $telemetryBuffer = null,
        ?FeatureFlags $featureFlags = null,
        ?TenantAuthorizer $authorizer = null
    ) {
        $this->schema = $schema ?? new TsBillingMeteringSidecarApiSchema();
        $this->compiler = $compiler ?? new StateMachineCompiler($this->schema);
        $this->checksumChain = $checksumChain ?? new ChecksumChain($this->schema);
        $this->telemetryBuffer = $telemetryBuffer ?? new TelemetryRingBuffer();
        $this->featureFlags = $featureFlags ?? new FeatureFlags();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
    }

    /**
     * @param array<string, mixed> $rawPayload
     * @param (callable(array<string, mixed>): array<string, mixed>)|null $sidecarDispatcher
     * @return array<string, mixed>
     */
    public function executePipeline(
        string $tenantId,
        string $idempotencyKey,
        array $rawPayload,
        string $correlationId,
        ?callable $sidecarDispatcher = null
    ): array {
        $startNs = hrtime(true);

        $validation = $this->schema->validateExecutePayload($rawPayload);
        if (!$validation['valid']) {
            throw new DomainException(
                'Execute payload validation failed.',
                'VALIDATION_ERROR',
                422,
                ['errors' => $validation['errors']]
            );
        }

        /** @var array<string, mixed> $normalized */
        $normalized = $validation['normalized'];

        /** @var array<string, mixed> $dagDefinition */
        $dagDefinition = is_array($normalized['dag'] ?? null) ? $normalized['dag'] : [];
        $compiledDag = $this->compiler->compileDag($dagDefinition);

        $meteringSummary = $this->computeMeteringSummary($normalized);
        $requestFingerprint = $this->schema->requestFingerprint($normalized);
        $executionId = 'exec_' . substr(hash('sha256', $tenantId . ':' . $idempotencyKey . ':' . $requestFingerprint), 0, 24);

        $degradedFallbackUsed = false;
        $errorEnvelope = null;
        $offlineFallback = null;
        $sidecarResult = [
            'mode' => 'in_process',
            'dag_order' => $compiledDag['order'],
        ];

        $finalStatus = 'CHECKPOINTED';
        if ($sidecarDispatcher !== null) {
            $compiledContext = [
                'execution_id' => $executionId,
                'tenant_id' => $tenantId,
                'idempotency_key' => $idempotencyKey,
                'correlation_id' => $correlationId,
                'request_fingerprint' => $requestFingerprint,
                'compiled_dag' => $compiledDag,
                'metering_summary' => $meteringSummary,
                'normalized_payload' => $normalized,
            ];

            $dispatchResult = $sidecarDispatcher($compiledContext);
            $dispatchOk = (bool) ($dispatchResult['ok'] ?? false);
            $dispatchDegraded = (bool) ($dispatchResult['degraded_fallback_used'] ?? false);
            $sidecarResult = is_array($dispatchResult['sidecar_result'] ?? null)
                ? $dispatchResult['sidecar_result']
                : [];

            if ($dispatchDegraded || !$dispatchOk) {
                $degradedFallbackUsed = true;
                $finalStatus = 'DEGRADED_FALLBACK';
                $errorEnvelope = is_array($dispatchResult['error_envelope'] ?? null)
                    ? $dispatchResult['error_envelope']
                    : [
                        'code' => 'OWN20_PROVIDER_UNAVAILABLE',
                        'retryable' => true,
                        'degraded_fallback_used' => true,
                        'correlation_id' => $correlationId,
                    ];
                $offlineFallback = $this->computeDeterministicOfflineFallback(
                    $tenantId,
                    $idempotencyKey,
                    $meteringSummary,
                    $compiledDag,
                    $correlationId
                );
            }
        }

        $this->compiler->assertTransition('QUEUED', 'VALIDATED');
        $this->compiler->assertTransition('VALIDATED', 'METERING');
        $this->compiler->assertTransition('METERING', $finalStatus);

        $stepDefinitions = [
            [
                'status' => 'QUEUED',
                'payload' => [
                    'stage' => 'queued',
                    'request_fingerprint' => $requestFingerprint,
                ],
                'degraded' => false,
            ],
            [
                'status' => 'VALIDATED',
                'payload' => [
                    'stage' => 'validated',
                    'dag_hash' => $compiledDag['dag_hash'],
                    'node_count' => $compiledDag['node_count'],
                ],
                'degraded' => false,
            ],
            [
                'status' => 'METERING',
                'payload' => [
                    'stage' => 'metering',
                    'total_minor' => $meteringSummary['total_minor'],
                    'event_count' => $meteringSummary['event_count'],
                    'currency' => $meteringSummary['currency'],
                ],
                'degraded' => false,
            ],
            [
                'status' => $finalStatus,
                'payload' => [
                    'stage' => $degradedFallbackUsed ? 'degraded_fallback' : 'checkpointed',
                    'degraded_fallback_used' => $degradedFallbackUsed,
                    'total_minor' => $meteringSummary['total_minor'],
                    'receipt_hash' => $offlineFallback['receipt_hash'] ?? null,
                ],
                'degraded' => $degradedFallbackUsed,
            ],
        ];

        $previousChecksum = ChecksumChain::GENESIS_CHECKSUM;
        $currentChecksum = ChecksumChain::GENESIS_CHECKSUM;
        $checkpoints = [];
        $events = [];
        $sequence = 0;

        foreach ($stepDefinitions as $step) {
            $sequence++;
            $previousChecksum = $currentChecksum;
            $currentChecksum = $this->checksumChain->compute(
                $previousChecksum,
                $tenantId,
                $idempotencyKey,
                $step['status'],
                $step['payload']
            );

            $checkpoints[] = [
                'sequence' => $sequence,
                'status' => $step['status'],
                'previous_checksum' => $previousChecksum,
                'audit_checksum' => $currentChecksum,
                'payload' => $step['payload'],
            ];

            $events[] = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $step['status'],
                $currentChecksum,
                $correlationId,
                $step['payload'],
                $sequence,
                $step['degraded']
            );
        }

        $recordPayload = [
            'execution_id' => $executionId,
            'normalized_request' => $normalized,
            'compiled_dag' => $compiledDag,
            'metering_summary' => $meteringSummary,
            'sidecar_result' => $sidecarResult,
            'offline_fallback' => $offlineFallback,
            'checkpoints' => $checkpoints,
        ];

        $durationMs = (hrtime(true) - $startNs) / 1_000_000.0;
        if ($this->featureFlags->isEnabled('r20_f01_otel_spans')) {
            $this->telemetryBuffer->recordSpan(
                'r20_f01.execute_pipeline',
                $correlationId,
                $tenantId,
                $durationMs,
                $degradedFallbackUsed ? 'DEGRADED' : 'OK',
                [
                    'execution_id' => $executionId,
                    'status' => $finalStatus,
                    'degraded_fallback_used' => $degradedFallbackUsed,
                    'event_count' => $meteringSummary['event_count'],
                ]
            );
        }

        return [
            'execution_id' => $executionId,
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $finalStatus,
            'request_fingerprint' => $requestFingerprint,
            'audit_checksum' => $currentChecksum,
            'previous_checksum' => $previousChecksum,
            'degraded_fallback_used' => $degradedFallbackUsed,
            'error_envelope' => $errorEnvelope,
            'correlation_id' => $correlationId,
            'payload' => $recordPayload,
            'events' => $events,
        ];
    }

    /**
     * @param array<string, mixed> $currentPayload
     * @param array<string, mixed> $transitionInput
     * @return array{
     *     status: string,
     *     previous_checksum: string,
     *     audit_checksum: string,
     *     payload: array<string, mixed>,
     *     event: array<string, mixed>
     * }
     */
    public function computeTransition(
        string $tenantId,
        string $idempotencyKey,
        string $currentStatus,
        string $currentChecksum,
        array $currentPayload,
        array $transitionInput,
        string $correlationId
    ): array {
        $startNs = hrtime(true);

        $validation = $this->schema->validateTransitionPayload($transitionInput);
        if (!$validation['valid']) {
            throw new DomainException(
                'Transition payload validation failed.',
                'VALIDATION_ERROR',
                422,
                ['errors' => $validation['errors']]
            );
        }

        /** @var array<string, mixed> $normalized */
        $normalized = $validation['normalized'];
        $targetStatus = (string) $normalized['target_status'];

        $this->compiler->assertTransition($currentStatus, $targetStatus);

        $checkpoints = is_array($currentPayload['checkpoints'] ?? null)
            ? array_values($currentPayload['checkpoints'])
            : [];
        $sequence = count($checkpoints) + 1;

        $executionId = is_string($currentPayload['execution_id'] ?? null) && $currentPayload['execution_id'] !== ''
            ? $currentPayload['execution_id']
            : 'exec_' . substr(hash('sha256', $tenantId . ':' . $idempotencyKey), 0, 24);

        $stepPayload = [
            'stage' => 'transition',
            'from_status' => $currentStatus,
            'target_status' => $targetStatus,
            'metering_delta' => is_array($normalized['metering_delta'] ?? null) ? $normalized['metering_delta'] : [],
        ];
        if (isset($normalized['checkpoint_note']) && is_string($normalized['checkpoint_note'])) {
            $stepPayload['checkpoint_note'] = $normalized['checkpoint_note'];
        }

        $nextChecksum = $this->checksumChain->compute(
            $currentChecksum,
            $tenantId,
            $idempotencyKey,
            $targetStatus,
            $stepPayload
        );

        $checkpoints[] = [
            'sequence' => $sequence,
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'audit_checksum' => $nextChecksum,
            'payload' => $stepPayload,
        ];

        $nextPayload = $currentPayload;
        $nextPayload['execution_id'] = $executionId;
        $nextPayload['checkpoints'] = $checkpoints;

        $degraded = $targetStatus === 'DEGRADED_FALLBACK';
        $cloudEvent = $this->schema->buildEventEnvelope(
            $executionId,
            $tenantId,
            $targetStatus,
            $nextChecksum,
            $correlationId,
            $stepPayload,
            $sequence,
            $degraded
        );

        $durationMs = (hrtime(true) - $startNs) / 1_000_000.0;
        if ($this->featureFlags->isEnabled('r20_f01_otel_spans')) {
            $this->telemetryBuffer->recordSpan(
                'r20_f01.compute_transition',
                $correlationId,
                $tenantId,
                $durationMs,
                'OK',
                [
                    'execution_id' => $executionId,
                    'from_status' => $currentStatus,
                    'target_status' => $targetStatus,
                    'sequence' => $sequence,
                ]
            );
        }

        return [
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'audit_checksum' => $nextChecksum,
            'payload' => $nextPayload,
            'event' => $cloudEvent,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return list<array{id: string, event: string, data: array<string, mixed>}>
     */
    public function buildSseFrames(
        string $executionId,
        string $tenantId,
        string $correlationId,
        array $payload,
        string $currentStatus,
        string $currentChecksum,
        bool $degradedFallback = false
    ): array {
        $frames = [];
        $checkpoints = is_array($payload['checkpoints'] ?? null) ? $payload['checkpoints'] : [];

        if ($checkpoints !== []) {
            $index = 0;
            foreach ($checkpoints as $checkpoint) {
                $index++;
                if (!is_array($checkpoint)) {
                    continue;
                }
                $cpStatus = is_string($checkpoint['status'] ?? null) ? $checkpoint['status'] : $currentStatus;
                $cpChecksum = is_string($checkpoint['audit_checksum'] ?? null) ? $checkpoint['audit_checksum'] : $currentChecksum;
                $cpSequence = is_int($checkpoint['sequence'] ?? null) ? $checkpoint['sequence'] : $index;
                $cpPayload = is_array($checkpoint['payload'] ?? null) ? $checkpoint['payload'] : [];
                $cpDegraded = $cpStatus === 'DEGRADED_FALLBACK' || ($degradedFallback && $cpStatus === $currentStatus);

                $event = $this->schema->buildEventEnvelope(
                    $executionId,
                    $tenantId,
                    $cpStatus,
                    $cpChecksum,
                    $correlationId,
                    $cpPayload,
                    $cpSequence,
                    $cpDegraded
                );

                $frames[] = [
                    'id' => $event['id'],
                    'event' => TsBillingMeteringSidecarApiSchema::EVENT_TYPE,
                    'data' => $event,
                ];
            }
        }

        if ($frames === []) {
            $event = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $currentStatus,
                $currentChecksum,
                $correlationId,
                $payload,
                1,
                $degradedFallback
            );

            $frames[] = [
                'id' => $event['id'],
                'event' => TsBillingMeteringSidecarApiSchema::EVENT_TYPE,
                'data' => $event,
            ];
        }

        return $frames;
    }

    /**
     * @param array<string, mixed> $meteringSummary
     * @param array<string, mixed> $compiledDag
     * @return array{
     *     fallback_mode: string,
     *     computed_total_minor: int,
     *     subtotal_minor: int,
     *     tax_minor: int,
     *     currency: string,
     *     billing_period: string,
     *     dag_hash: string,
     *     receipt_hash: string
     * }
     */
    public function computeDeterministicOfflineFallback(
        string $tenantId,
        string $idempotencyKey,
        array $meteringSummary,
        array $compiledDag,
        string $correlationId
    ): array {
        $subtotalMinor = is_int($meteringSummary['subtotal_minor'] ?? null) ? $meteringSummary['subtotal_minor'] : 0;
        $taxMinor = is_int($meteringSummary['tax_minor'] ?? null) ? $meteringSummary['tax_minor'] : 0;
        $computedTotalMinor = is_int($meteringSummary['total_minor'] ?? null)
            ? $meteringSummary['total_minor']
            : ($subtotalMinor + $taxMinor);
        $currency = is_string($meteringSummary['currency'] ?? null) ? $meteringSummary['currency'] : 'USD';
        $billingPeriod = is_string($meteringSummary['billing_period'] ?? null) ? $meteringSummary['billing_period'] : '';
        $dagHash = is_string($compiledDag['dag_hash'] ?? null) ? $compiledDag['dag_hash'] : '';

        $receiptHash = hash('sha256', $this->schema->canonicalJson([
            'fallback_mode' => 'deterministic_local_l1',
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'correlation_id' => $correlationId,
            'subtotal_minor' => $subtotalMinor,
            'tax_minor' => $taxMinor,
            'computed_total_minor' => $computedTotalMinor,
            'currency' => $currency,
            'billing_period' => $billingPeriod,
            'dag_hash' => $dagHash,
        ]));

        return [
            'fallback_mode' => 'deterministic_local_l1',
            'computed_total_minor' => $computedTotalMinor,
            'subtotal_minor' => $subtotalMinor,
            'tax_minor' => $taxMinor,
            'currency' => $currency,
            'billing_period' => $billingPeriod,
            'dag_hash' => $dagHash,
            'receipt_hash' => $receiptHash,
        ];
    }

    public function getTelemetryBuffer(): TelemetryRingBuffer
    {
        return $this->telemetryBuffer;
    }

    public function getFeatureFlags(): FeatureFlags
    {
        return $this->featureFlags;
    }

    public function getSchema(): TsBillingMeteringSidecarApiSchema
    {
        return $this->schema;
    }

    public function getCompiler(): StateMachineCompiler
    {
        return $this->compiler;
    }

    public function getChecksumChain(): ChecksumChain
    {
        return $this->checksumChain;
    }

    public function getAuthorizer(): TenantAuthorizer
    {
        return $this->authorizer;
    }

    /**
     * @param array<string, mixed> $normalized
     * @return array{
     *     subtotal_minor: int,
     *     tax_minor: int,
     *     total_minor: int,
     *     event_count: int,
     *     currency: string,
     *     billing_period: string,
     *     by_metric: array<string, array{
     *         quantity: float,
     *         subtotal_minor: int,
     *         tax_minor: int,
     *         total_minor: int,
     *         event_count: int
     *     }>
     * }
     */
    private function computeMeteringSummary(array $normalized): array
    {
        $events = is_array($normalized['metering_events'] ?? null) ? $normalized['metering_events'] : [];
        $subtotalMinor = 0;
        $taxMinor = 0;
        $eventCount = 0;

        /** @var array<string, array{quantity: float, subtotal_minor: int, tax_minor: int, total_minor: int, event_count: int}> $byMetric */
        $byMetric = [];

        foreach ($events as $event) {
            if (!is_array($event)) {
                continue;
            }
            $metricKey = (string) ($event['metric_key'] ?? '');
            $quantity = (float) ($event['quantity'] ?? 0);
            $unitPriceMinor = (int) ($event['unit_price_minor'] ?? 0);
            $taxRateBps = (int) ($event['tax_rate_bps'] ?? 0);

            $lineSubtotal = (int) round($quantity * $unitPriceMinor);
            $lineTax = (int) round(($lineSubtotal * $taxRateBps) / 10000);
            $lineTotal = $lineSubtotal + $lineTax;

            $subtotalMinor += $lineSubtotal;
            $taxMinor += $lineTax;
            $eventCount++;

            if (!array_key_exists($metricKey, $byMetric)) {
                $byMetric[$metricKey] = [
                    'quantity' => 0.0,
                    'subtotal_minor' => 0,
                    'tax_minor' => 0,
                    'total_minor' => 0,
                    'event_count' => 0,
                ];
            }

            $byMetric[$metricKey]['quantity'] = round($byMetric[$metricKey]['quantity'] + $quantity, 6);
            $byMetric[$metricKey]['subtotal_minor'] += $lineSubtotal;
            $byMetric[$metricKey]['tax_minor'] += $lineTax;
            $byMetric[$metricKey]['total_minor'] += $lineTotal;
            $byMetric[$metricKey]['event_count']++;
        }

        ksort($byMetric, SORT_STRING);

        return [
            'subtotal_minor' => $subtotalMinor,
            'tax_minor' => $taxMinor,
            'total_minor' => $subtotalMinor + $taxMinor,
            'event_count' => $eventCount,
            'currency' => (string) ($normalized['currency'] ?? 'USD'),
            'billing_period' => (string) ($normalized['billing_period'] ?? ''),
            'by_metric' => $byMetric,
        ];
    }
}
