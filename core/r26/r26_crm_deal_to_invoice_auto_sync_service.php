<?php

declare(strict_types=1);

namespace Core\R26;

class R26CrmDealToInvoiceAutoSyncService
{
    /** @var array<string, list<string>> */
    private const ALLOWED_TRANSITIONS = [
        'QUEUED' => ['VALIDATED', 'FAILED', 'CANCELLED'],
        'VALIDATED' => ['EXTRACTED', 'FAILED', 'CANCELLED'],
        'EXTRACTED' => ['GROUNDED', 'INVOICE_DRAFTED', 'SYNCED', 'DEGRADED_FALLBACK', 'NEEDS_REVIEW', 'FAILED', 'CANCELLED'],
        'GROUNDED' => ['INVOICE_DRAFTED', 'SYNCED', 'DEGRADED_FALLBACK', 'NEEDS_REVIEW', 'FAILED', 'CANCELLED'],
        'INVOICE_DRAFTED' => ['SYNCED', 'DEGRADED_FALLBACK', 'NEEDS_REVIEW', 'APPROVED', 'FAILED', 'CANCELLED'],
        'SYNCED' => ['NEEDS_REVIEW', 'APPROVED', 'COMPLETED', 'FAILED', 'CANCELLED'],
        'DEGRADED_FALLBACK' => ['NEEDS_REVIEW', 'APPROVED', 'SYNCED', 'COMPLETED', 'FAILED', 'CANCELLED'],
        'NEEDS_REVIEW' => ['APPROVED', 'SYNCED', 'COMPLETED', 'FAILED', 'CANCELLED'],
        'APPROVED' => ['SYNCED', 'COMPLETED', 'FAILED', 'CANCELLED'],
        'FAILED' => ['QUEUED', 'CANCELLED'],
        'COMPLETED' => [],
        'CANCELLED' => [],
    ];

    private R26CrmDealToInvoiceAutoSyncSchema $schema;

    private HybridDealExtractor $extractor;

    private ChecksumChain $checksumChain;

    private TelemetryRingBuffer $telemetryBuffer;

    private FeatureFlags $featureFlags;

    public function __construct(
        ?R26CrmDealToInvoiceAutoSyncSchema $schema = null,
        ?HybridDealExtractor $extractor = null,
        ?ChecksumChain $checksumChain = null,
        ?TelemetryRingBuffer $telemetryBuffer = null,
        ?FeatureFlags $featureFlags = null
    ) {
        $this->schema = $schema ?? new R26CrmDealToInvoiceAutoSyncSchema();
        $this->extractor = $extractor ?? new HybridDealExtractor();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->telemetryBuffer = $telemetryBuffer ?? new TelemetryRingBuffer();
        $this->featureFlags = $featureFlags ?? new FeatureFlags();
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function executeSync(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        string $correlationId,
        ?callable $sidecarDispatcher = null
    ): array {
        $startedAt = microtime(true);

        if (!$this->featureFlags->isEnabled('r20_f04_enabled')) {
            throw new DomainException(
                'Feature R20-F04 is currently disabled.',
                'FEATURE_DISABLED',
                503,
                ['feature_id' => R26CrmDealToInvoiceAutoSyncSchema::FEATURE_ID],
                true
            );
        }

        if (trim($tenantId) === '') {
            throw new DomainException(
                'Tenant identifier is required.',
                'UNAUTHENTICATED_TENANT',
                401
            );
        }

        if (trim($idempotencyKey) === '') {
            throw new DomainException(
                'Idempotency key is required.',
                'INVALID_IDEMPOTENCY_KEY',
                422
            );
        }

        $validation = $this->schema->validateExecutePayload($payload);
        if (!$validation['valid']) {
            throw new DomainException(
                'Execute payload failed schema validation.',
                'SCHEMA_VALIDATION_FAILED',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalized = $validation['normalized'];
        $crmDeal = is_array($normalized['crm_deal'] ?? null) ? $normalized['crm_deal'] : [];
        $requestFingerprint = $this->schema->requestFingerprint($normalized);

        $checkpoints = [];
        $previousChecksum = ChecksumChain::GENESIS_CHECKSUM;

        $validatedPayload = [
            'deal_id' => $normalized['deal_id'],
            'request_fingerprint' => $requestFingerprint,
            'schema_version' => $normalized['schema_version'],
        ];
        $validatedChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            'VALIDATED',
            $validatedPayload
        );
        $checkpoints[] = [
            'status' => 'VALIDATED',
            'previous_checksum' => $previousChecksum,
            'checksum' => $validatedChecksum,
            'payload' => $validatedPayload,
        ];
        $previousChecksum = $validatedChecksum;

        $r38ModelOutput = null;
        $degradedFallback = false;
        $providerErrorEnvelope = null;
        $forceFallback = (bool) ($normalized['force_fallback'] ?? false);

        if ($forceFallback) {
            $degradedFallback = true;
            $providerErrorEnvelope = $this->buildProviderUnavailableEnvelope(
                'R38 sidecar bypassed via force_fallback; deterministic heuristic extractor engaged.',
                $correlationId,
                ['reason' => 'force_fallback', 'fallback_engine' => 'heuristic_deterministic']
            );
        } elseif ($sidecarDispatcher !== null && $this->featureFlags->isEnabled('r20_f04_r38_routing')) {
            try {
                $sidecarResult = $sidecarDispatcher($crmDeal, $correlationId, $tenantId);
                if (is_array($sidecarResult)) {
                    $sidecarDegraded = ($sidecarResult['degraded_fallback_used'] ?? false) === true
                        || ($sidecarResult['status'] ?? null) === 'UNAVAILABLE';
                    if ($sidecarDegraded) {
                        $degradedFallback = true;
                        $providerErrorEnvelope = $this->buildProviderUnavailableEnvelope(
                            'R38 sidecar reported degraded availability; deterministic fallback engaged.',
                            $correlationId,
                            [
                                'reason' => is_string($sidecarResult['reason'] ?? null)
                                    ? $sidecarResult['reason']
                                    : 'sidecar_degraded',
                                'fallback_engine' => 'heuristic_deterministic',
                            ]
                        );
                    } else {
                        $extractedNode = $sidecarResult['extracted'] ?? $sidecarResult;
                        $r38ModelOutput = is_array($extractedNode) ? $extractedNode : null;
                    }
                }
            } catch (\Throwable $exception) {
                if (!$this->featureFlags->isEnabled('r20_f04_offline_fallback')) {
                    throw new DomainException(
                        'R38 provider is unavailable and offline fallback is disabled.',
                        'OWN20_PROVIDER_UNAVAILABLE',
                        503,
                        ['reason' => $exception->getMessage()],
                        true,
                        $exception
                    );
                }

                $degradedFallback = true;
                $r38ModelOutput = null;
                $providerErrorEnvelope = $this->buildProviderUnavailableEnvelope(
                    'R38 provider unavailable; deterministic heuristic fallback engaged.',
                    $correlationId,
                    [
                        'reason' => $exception->getMessage(),
                        'fallback_engine' => 'heuristic_deterministic',
                    ]
                );
            }
        }

        $extraction = $this->extractor->extract($crmDeal, $r38ModelOutput);

        $extractedCheckpointPayload = [
            'deal_id' => $normalized['deal_id'],
            'extraction_engine' => $extraction['extraction_engine'],
            'schema_compliant' => $extraction['schema_compliant'],
            'totals' => $extraction['totals'],
            'calibration' => $extraction['calibration'],
            'grounded_ratio' => $extraction['grounding']['grounded_ratio'],
        ];
        $extractedChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            'EXTRACTED',
            $extractedCheckpointPayload
        );
        $checkpoints[] = [
            'status' => 'EXTRACTED',
            'previous_checksum' => $previousChecksum,
            'checksum' => $extractedChecksum,
            'payload' => $extractedCheckpointPayload,
        ];
        $previousChecksum = $extractedChecksum;

        $finalStatus = $degradedFallback ? 'DEGRADED_FALLBACK' : 'SYNCED';
        $finalCheckpointPayload = [
            'deal_id' => $normalized['deal_id'],
            'status' => $finalStatus,
            'degraded_fallback_used' => $degradedFallback,
            'invoice_total' => $extraction['totals']['total'],
            'currency' => $extraction['totals']['currency'],
            'calibration_band' => $extraction['calibration']['calibration_band'],
            'auto_approve_eligible' => $extraction['calibration']['auto_approve_eligible'],
        ];
        $finalChecksum = $this->checksumChain->compute(
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            $finalStatus,
            $finalCheckpointPayload
        );
        $checkpoints[] = [
            'status' => $finalStatus,
            'previous_checksum' => $previousChecksum,
            'checksum' => $finalChecksum,
            'payload' => $finalCheckpointPayload,
        ];

        $durationMs = round((microtime(true) - $startedAt) * 1000.0, 3);

        if ($this->featureFlags->isEnabled('r20_f04_otel_spans')) {
            $this->telemetryBuffer->recordSpan(
                'r26.deal_to_invoice.execute_sync',
                $correlationId,
                $tenantId,
                $durationMs,
                $degradedFallback ? 'DEGRADED' : 'OK',
                [
                    'feature_id' => R26CrmDealToInvoiceAutoSyncSchema::FEATURE_ID,
                    'status' => $finalStatus,
                    'extraction_engine' => $extraction['extraction_engine'],
                    'degraded_fallback_used' => $degradedFallback,
                    'calibration_band' => $extraction['calibration']['calibration_band'],
                ]
            );
        }

        return [
            'feature_id' => R26CrmDealToInvoiceAutoSyncSchema::FEATURE_ID,
            'canonical_owner' => R26CrmDealToInvoiceAutoSyncSchema::CANONICAL_OWNER,
            'schema_version' => R26CrmDealToInvoiceAutoSyncSchema::SCHEMA_VERSION,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'correlation_id' => $correlationId,
            'request_fingerprint' => $requestFingerprint,
            'status' => $finalStatus,
            'degraded_fallback_used' => $degradedFallback,
            'provider_error' => $providerErrorEnvelope,
            'extraction' => $extraction,
            'invoice_draft' => $extraction['invoice_draft'],
            'line_items' => $extraction['line_items'],
            'totals' => $extraction['totals'],
            'grounding' => $extraction['grounding'],
            'calibration' => $extraction['calibration'],
            'audit_checksum' => $finalChecksum,
            'checkpoints' => $checkpoints,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param array<string, mixed> $currentPayload
     * @param array<string, mixed> $transitionPayload
     * @return array<string, mixed>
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

        $validation = $this->schema->validateTransitionPayload($transitionPayload);
        if (!$validation['valid']) {
            throw new DomainException(
                'Transition payload failed validation.',
                'INVALID_TRANSITION_PAYLOAD',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalizedCurrent = strtoupper(trim($currentStatus));
        $targetStatus = (string) $validation['normalized']['target_status'];

        if (!isset(self::ALLOWED_TRANSITIONS[$normalizedCurrent])) {
            throw new DomainException(
                'Current execution status is invalid.',
                'INVALID_CURRENT_STATUS',
                422,
                ['current_status' => $normalizedCurrent]
            );
        }

        if (!in_array($targetStatus, self::ALLOWED_TRANSITIONS[$normalizedCurrent], true)) {
            throw new DomainException(
                sprintf('Transition from %s to %s is not permitted.', $normalizedCurrent, $targetStatus),
                'INVALID_STATE_TRANSITION',
                409,
                [
                    'from' => $normalizedCurrent,
                    'to' => $targetStatus,
                ]
            );
        }

        $nextPayload = array_merge($currentPayload, [
            'status' => $targetStatus,
            'previous_status' => $normalizedCurrent,
            'transition_reason' => $validation['normalized']['reason'],
            'actor_note' => $validation['normalized']['actor_note'],
            'transition_metadata' => $validation['normalized']['metadata'],
        ]);

        $newChecksum = $this->checksumChain->compute(
            $currentChecksum,
            $tenantId,
            $idempotencyKey,
            $targetStatus,
            $nextPayload
        );

        $checkpoint = [
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'checksum' => $newChecksum,
            'payload' => $nextPayload,
        ];

        $durationMs = round((microtime(true) - $startedAt) * 1000.0, 3);
        if ($this->featureFlags->isEnabled('r20_f04_otel_spans')) {
            $this->telemetryBuffer->recordSpan(
                'r26.deal_to_invoice.transition',
                $correlationId,
                $tenantId,
                $durationMs,
                'OK',
                [
                    'from_status' => $normalizedCurrent,
                    'to_status' => $targetStatus,
                ]
            );
        }

        return [
            'previous_status' => $normalizedCurrent,
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'audit_checksum' => $newChecksum,
            'payload' => $nextPayload,
            'checkpoint' => $checkpoint,
            'correlation_id' => $correlationId,
            'duration_ms' => $durationMs,
        ];
    }

    /**
     * @param array<string, mixed> $persistedPayload
     * @return list<array{id: string, event: string, data: array<string, mixed>, raw: string}>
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
        $frameSpecs = [
            [
                'sequence' => 1,
                'event' => 'r26.deal_sync.validated',
                'status' => 'VALIDATED',
                'data' => [
                    'stage' => 'validated',
                    'deal_id' => $persistedPayload['deal_id']
                        ?? ($persistedPayload['invoice_draft']['external_deal_id'] ?? ''),
                ],
            ],
            [
                'sequence' => 2,
                'event' => 'r26.deal_sync.extracted',
                'status' => 'EXTRACTED',
                'data' => [
                    'stage' => 'extracted',
                    'totals' => $persistedPayload['totals'] ?? [],
                    'calibration' => $persistedPayload['calibration'] ?? [],
                    'grounded_ratio' => $persistedPayload['grounding']['grounded_ratio'] ?? 0.0,
                ],
            ],
            [
                'sequence' => 3,
                'event' => $degradedFallback ? 'r26.deal_sync.degraded_fallback' : 'r26.deal_sync.completed',
                'status' => $status,
                'data' => [
                    'stage' => 'terminal',
                    'invoice_draft' => $persistedPayload['invoice_draft'] ?? [],
                    'totals' => $persistedPayload['totals'] ?? [],
                ],
            ],
        ];

        $frames = [];
        foreach ($frameSpecs as $spec) {
            $envelope = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $correlationId,
                (string) $spec['status'],
                $auditChecksum,
                (int) $spec['sequence'],
                $spec['data'],
                $degradedFallback
            );

            $encoded = $this->schema->canonicalJson($envelope);
            $frameId = (string) $envelope['id'];
            $eventName = (string) $spec['event'];

            $frames[] = [
                'id' => $frameId,
                'event' => $eventName,
                'data' => $envelope,
                'raw' => "id: {$frameId}\nevent: {$eventName}\ndata: {$encoded}\n\n",
            ];
        }

        return $frames;
    }

    public function verifyWebhookSignature(string $rawBody, string $signatureHeader, string $secret): bool
    {
        if ($secret === '' || trim($signatureHeader) === '') {
            return false;
        }

        $provided = trim($signatureHeader);
        if (str_starts_with(strtolower($provided), 'sha256=')) {
            $provided = substr($provided, 7);
        }

        $provided = strtolower(trim($provided));
        if ($provided === '' || preg_match('/^[a-f0-9]{64}\z/', $provided) !== 1) {
            return false;
        }

        $expected = hash_hmac('sha256', $rawBody, $secret);

        return hash_equals($expected, $provided);
    }

    public function getSchema(): R26CrmDealToInvoiceAutoSyncSchema
    {
        return $this->schema;
    }

    public function getExtractor(): HybridDealExtractor
    {
        return $this->extractor;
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
     * @param array<string, mixed> $details
     * @return array{
     *     code: string,
     *     error_code: string,
     *     message: string,
     *     http_status: int,
     *     retryable: bool,
     *     correlation_id: string,
     *     details: array<string, mixed>
     * }
     */
    private function buildProviderUnavailableEnvelope(
        string $message,
        string $correlationId,
        array $details = []
    ): array {
        $exception = new DomainException(
            $message,
            'OWN20_PROVIDER_UNAVAILABLE',
            503,
            $details,
            true
        );

        return $exception->toErrorEnvelope($correlationId);
    }
}
