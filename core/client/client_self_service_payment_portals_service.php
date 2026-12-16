<?php

declare(strict_types=1);

namespace Core\Client;

use Throwable;

final class ClientSelfServicePaymentPortalsService
{
    /** @var array<string, list<string>> */
    private const ALLOWED_TRANSITIONS = [
        'VERIFIED' => ['PAYMENT_INITIATED', 'SETTLED', 'REVOKED', 'CANCELLED'],
        'DEGRADED_FALLBACK' => ['VERIFIED', 'PAYMENT_INITIATED', 'REVOKED', 'CANCELLED'],
        'DENIED' => ['REVOKED', 'CANCELLED'],
        'PAYMENT_INITIATED' => ['SETTLED', 'FAILED', 'CANCELLED'],
        'FAILED' => [],
        'REVOKED' => [],
        'SETTLED' => [],
        'CANCELLED' => [],
    ];

    private ClientSelfServicePaymentPortalsSchema $schema;
    private DagRuleEvaluator $evaluator;
    private CryptographicDigestVerifier $verifier;
    private ChecksumChain $checksumChain;
    private TelemetryRingBuffer $telemetryBuffer;
    private FeatureFlags $featureFlags;
    private ?ClientSelfServicePaymentPortalsAdapter $adapter;

    public function __construct(
        ?ClientSelfServicePaymentPortalsSchema $schema = null,
        ?DagRuleEvaluator $evaluator = null,
        ?CryptographicDigestVerifier $verifier = null,
        ?ChecksumChain $checksumChain = null,
        ?TelemetryRingBuffer $telemetryBuffer = null,
        ?FeatureFlags $featureFlags = null,
        ?ClientSelfServicePaymentPortalsAdapter $adapter = null
    ) {
        $this->featureFlags = $featureFlags ?? new FeatureFlags();
        $this->schema = $schema ?? new ClientSelfServicePaymentPortalsSchema();
        $this->evaluator = $evaluator ?? new DagRuleEvaluator(
            512,
            60.0,
            $this->featureFlags->isDagCacheEnabled()
        );
        $this->verifier = $verifier ?? new CryptographicDigestVerifier();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->telemetryBuffer = $telemetryBuffer ?? new TelemetryRingBuffer();
        $this->adapter = $adapter;
    }

    /**
     * @param array<string, mixed> $payload
     * @param (callable(array<string, mixed>, string): array<string, mixed>)|null $sidecarDispatcher
     * @return array<string, mixed>
     */
    public function executeVerification(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        string $correlationId,
        ?callable $sidecarDispatcher = null
    ): array {
        $startedAt = hrtime(true);

        if (!$this->featureFlags->isFeatureEnabled()) {
            throw new DomainException(
                'FEATURE_DISABLED',
                'Client Self-Service Payment Portals (R20-F05) is currently disabled.',
                503,
                ['feature_id' => ClientSelfServicePaymentPortalsSchema::FEATURE_ID],
                true
            );
        }

        $validation = $this->schema->validateExecutePayload($payload);
        if (!$validation['valid']) {
            throw new DomainException(
                'VALIDATION_ERROR',
                'Execute payload failed schema validation.',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalized = $validation['normalized'];
        $signablePayload = $this->extractSignablePayload($normalized);

        $rules = is_array($normalized['rules'] ?? null) ? $normalized['rules'] : [];
        $requireEd25519 = $this->featureFlags->isEd25519Required()
            || (bool) ($rules['require_ed25519'] ?? false);

        $digestSha256 = is_string($normalized['digest_sha256'] ?? null) ? $normalized['digest_sha256'] : null;
        $signatureHex = is_string($normalized['ed25519_signature'] ?? null) ? $normalized['ed25519_signature'] : null;
        $publicKeyHex = is_string($normalized['ed25519_public_key'] ?? null) ? $normalized['ed25519_public_key'] : null;

        $integrity = $this->verifier->verifyPayloadIntegrity(
            $signablePayload,
            $digestSha256,
            $signatureHex,
            $publicKeyHex,
            $requireEd25519
        );

        $policyResult = $this->evaluator->evaluate(
            $tenantId,
            $normalized,
            [
                'digest_verified' => $integrity['digest_verified'],
                'signature_verified' => $integrity['signature_verified'],
                'ed25519_required' => $requireEd25519,
            ]
        );

        $status = $policyResult['decision'] === 'ALLOW' ? 'VERIFIED' : 'DENIED';
        $degradedFallback = false;
        $sidecarResult = null;

        if ($status === 'VERIFIED' && ($sidecarDispatcher !== null || $this->featureFlags->isMtlsSidecarEnabled())) {
            $dispatchContext = [
                'tenant_id' => $tenantId,
                'idempotency_key' => $idempotencyKey,
                'payload' => $normalized,
                'policy_digest' => $policyResult['policy_digest'],
                'payload_digest' => $integrity['digest'],
            ];

            try {
                if ($sidecarDispatcher !== null) {
                    $sidecarResult = $sidecarDispatcher($dispatchContext, $correlationId);
                } elseif ($this->adapter !== null) {
                    $sidecarResult = $this->adapter->dispatch($dispatchContext, $correlationId);
                } else {
                    $sidecarResult = (new ClientSelfServicePaymentPortalsAdapter(
                        ClientSelfServicePaymentPortalsAdapter::MODE_DEGRADED
                    ))->buildErrorEnvelope($correlationId, true, true);
                }
            } catch (Throwable) {
                $sidecarResult = (new ClientSelfServicePaymentPortalsAdapter(
                    ClientSelfServicePaymentPortalsAdapter::MODE_DEGRADED
                ))->buildErrorEnvelope($correlationId, true, true);
            }

            $errorCode = $sidecarResult['error_code'] ?? ($sidecarResult['code'] ?? null);
            $isOk = ($sidecarResult['ok'] ?? true) === true;

            if (!$isOk || $errorCode === ClientSelfServicePaymentPortalsAdapter::ERROR_PROVIDER_UNAVAILABLE) {
                $status = 'DEGRADED_FALLBACK';
                $degradedFallback = true;
            }
        }

        $requestFingerprint = $this->schema->requestFingerprint($normalized);
        $persistedPayload = [
            'request' => $normalized,
            'request_fingerprint' => $requestFingerprint,
            'payload_digest' => $integrity['digest'],
            'digest_verified' => $integrity['digest_verified'],
            'signature_verified' => $integrity['signature_verified'],
            'policy' => $policyResult,
            'sidecar' => $sidecarResult,
            'degraded_fallback' => $degradedFallback,
            'degraded_fallback_used' => $degradedFallback,
            'provider_unavailable' => $degradedFallback,
            'error_envelope' => is_array($sidecarResult['error_envelope'] ?? null) ? $sidecarResult['error_envelope'] : (isset($sidecarResult['error_code']) ? $sidecarResult : null),
            'status' => $status,
            'version' => 1,
        ];

        $auditChecksum = $this->checksumChain->compute(
            ChecksumChain::GENESIS_CHECKSUM,
            $tenantId,
            $idempotencyKey,
            $status,
            $persistedPayload
        );

        $latencyMs = $this->elapsedMs($startedAt);
        $this->telemetryBuffer->recordSpan(
            'r20_f05.execute_verification',
            $correlationId,
            $tenantId,
            $latencyMs,
            $status === 'DENIED' ? 'DENIED' : ($degradedFallback ? 'DEGRADED' : 'OK'),
            [
                'status' => $status,
                'decision' => $policyResult['decision'],
                'cache_hit' => $policyResult['cache_hit'],
                'degraded_fallback' => $degradedFallback,
            'degraded_fallback_used' => $degradedFallback,
            'provider_unavailable' => $degradedFallback,
            'error_envelope' => is_array($sidecarResult['error_envelope'] ?? null) ? $sidecarResult['error_envelope'] : (isset($sidecarResult['error_code']) ? $sidecarResult : null),
            ]
        );

        return [
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'correlation_id' => $correlationId,
            'status' => $status,
            'degraded_fallback' => $degradedFallback,
            'degraded_fallback_used' => $degradedFallback,
            'provider_unavailable' => $degradedFallback,
            'error_envelope' => is_array($sidecarResult['error_envelope'] ?? null) ? $sidecarResult['error_envelope'] : (isset($sidecarResult['error_code']) ? $sidecarResult : null),
            'request_fingerprint' => $requestFingerprint,
            'payload_digest' => $integrity['digest'],
            'digest_verified' => $integrity['digest_verified'],
            'signature_verified' => $integrity['signature_verified'],
            'policy' => $policyResult,
            'sidecar' => $sidecarResult,
            'previous_checksum' => ChecksumChain::GENESIS_CHECKSUM,
            'audit_checksum' => $auditChecksum,
            'persisted_payload' => $persistedPayload,
            'version' => 1,
            'latency_ms' => $latencyMs,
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
        $startedAt = hrtime(true);

        $validation = $this->schema->validateTransitionPayload($transitionPayload);
        if (!$validation['valid']) {
            throw new DomainException(
                'VALIDATION_ERROR',
                'Transition payload failed schema validation.',
                422,
                ['errors' => $validation['errors']]
            );
        }

        $normalized = $validation['normalized'];
        $normalizedCurrent = strtoupper(trim($currentStatus));
        /** @var string $targetStatus */
        $targetStatus = $normalized['target_status'];
        /** @var int $expectedVersion */
        $expectedVersion = $normalized['expected_version'];
        /** @var string|null $reason */
        $reason = $normalized['reason'];

        $allowedTargets = self::ALLOWED_TRANSITIONS[$normalizedCurrent] ?? [];
        if (!in_array($targetStatus, $allowedTargets, true)) {
            throw new DomainException(
                'INVALID_STATE_TRANSITION',
                sprintf(
                    'State transition from "%s" to "%s" is not permitted.',
                    $normalizedCurrent,
                    $targetStatus
                ),
                409,
                [
                    'current_status' => $normalizedCurrent,
                    'target_status' => $targetStatus,
                    'allowed_targets' => $allowedTargets,
                ]
            );
        }

        $nextVersion = $expectedVersion + 1;
        $nextPayload = $currentPayload;
        $nextPayload['previous_status'] = $normalizedCurrent;
        $nextPayload['status'] = $targetStatus;
        $nextPayload['version'] = $nextVersion;
        if ($reason !== null) {
            $nextPayload['transition_reason'] = $reason;
        }

        $nextChecksum = $this->checksumChain->compute(
            $currentChecksum,
            $tenantId,
            $idempotencyKey,
            $targetStatus,
            $nextPayload
        );

        $latencyMs = $this->elapsedMs($startedAt);
        $this->telemetryBuffer->recordSpan(
            'r20_f05.compute_transition',
            $correlationId,
            $tenantId,
            $latencyMs,
            'OK',
            [
                'from_status' => $normalizedCurrent,
                'to_status' => $targetStatus,
                'version' => $nextVersion,
            ]
        );

        return [
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'correlation_id' => $correlationId,
            'previous_status' => $normalizedCurrent,
            'status' => $targetStatus,
            'previous_checksum' => $currentChecksum,
            'audit_checksum' => $nextChecksum,
            'version' => $nextVersion,
            'reason' => $reason,
            'persisted_payload' => $nextPayload,
            'latency_ms' => $latencyMs,
        ];
    }

    /**
     * @param array<string, mixed> $persistedPayload
     * @return list<array<string, mixed>>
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
        $stages = [
            1 => [
                'stage' => 'accepted',
                'status' => 'ACCEPTED',
                'data' => [
                    'stage' => 'accepted',
                    'execution_id' => $executionId,
                    'request_fingerprint' => $persistedPayload['request_fingerprint'] ?? null,
                ],
            ],
            2 => [
                'stage' => 'evaluated',
                'status' => $status,
                'data' => [
                    'stage' => 'evaluated',
                    'execution_id' => $executionId,
                    'policy' => $persistedPayload['policy'] ?? null,
                    'degraded_fallback' => $degradedFallback,
            'degraded_fallback_used' => $degradedFallback,
            'provider_unavailable' => $degradedFallback,
                ],
            ],
            3 => [
                'stage' => 'completed',
                'status' => $status,
                'data' => [
                    'stage' => 'completed',
                    'execution_id' => $executionId,
                    'status' => $status,
                    'audit_checksum' => $auditChecksum,
                    'degraded_fallback' => $degradedFallback,
            'degraded_fallback_used' => $degradedFallback,
            'provider_unavailable' => $degradedFallback,
                    'payload' => $persistedPayload,
                ],
            ],
        ];

        $frames = [];
        foreach ($stages as $sequence => $stageMeta) {
            $envelope = $this->schema->buildEventEnvelope(
                $executionId,
                $tenantId,
                $correlationId,
                $stageMeta['status'],
                $auditChecksum,
                $sequence,
                $stageMeta['data'],
                $degradedFallback
            );

            $encoded = json_encode(
                $envelope,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );

            $frames[] = [
                'id' => $envelope['id'],
                'event' => ClientSelfServicePaymentPortalsSchema::EVENT_TYPE,
                'sequence' => $sequence,
                'stage' => $stageMeta['stage'],
                'data' => $envelope,
                'sse' => sprintf(
                    "id: %s\nevent: %s\ndata: %s\n\n",
                    (string) $envelope['id'],
                    ClientSelfServicePaymentPortalsSchema::EVENT_TYPE,
                    $encoded
                ),
            ];
        }

        return $frames;
    }

    public function getSchema(): ClientSelfServicePaymentPortalsSchema
    {
        return $this->schema;
    }

    public function getEvaluator(): DagRuleEvaluator
    {
        return $this->evaluator;
    }

    public function getVerifier(): CryptographicDigestVerifier
    {
        return $this->verifier;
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
     * @param array<string, mixed> $normalized
     * @return array<string, mixed>
     */
    private function extractSignablePayload(array $normalized): array
    {
        unset(
            $normalized['digest_sha256'],
            $normalized['ed25519_signature'],
            $normalized['ed25519_public_key']
        );

        return $normalized;
    }

    private function elapsedMs(int $startedAtNs): float
    {
        return round((hrtime(true) - $startedAtNs) / 1_000_000, 3);
    }
}
