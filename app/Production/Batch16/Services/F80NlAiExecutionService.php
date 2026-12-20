<?php

declare(strict_types=1);

namespace App\Production\Batch16\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch16\Repositories\F80NlAiExecutionRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F80: Autonomous Natural-Language AI Execution — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - R38 financial guardrails: auto_wire_payout_requested === true rejected immediately with 400 AUTO_WIRE_PAYOUT_FORBIDDEN
 *  - Deterministic integer tax math: tax_cents = intdiv(subtotal_cents * tax_rate_bps, 10000), total_cents = subtotal_cents + tax_cents
 *  - Dual-approval HITL gate above $5,000 (total_cents > 500000)
 *  - [SES-2] deterministic fallback when tenant degrades: deterministic draft only
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F80NlAiExecutionService
{
    public const EVENT_TYPE = 'com.meridian.r20.autonomous_natural_language_ai_execution.v1';
    public const SOURCE = '/api/v2/invoise_rj/nl-ai-execution';
    public const CONTRACT_VERSION = 'internal.core.v1';
    public const DUAL_APPROVAL_ABOVE_USD = 5000;
    public const DUAL_APPROVAL_THRESHOLD_CENTS = 500000;

    /** @var array<int, string> */
    private const ALLOWED_MCP_ACTIONS = [
        'draft_invoice_or_quote',
        'validate_peppol_ubl',
        'reconcile_yodlee_feeds',
        'trigger_dunning_sequence',
        'generate_tax_audit_pack',
    ];

    public function __construct(
        private readonly F80NlAiExecutionRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                ['replayed' => true, 'status' => $existing['status']],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->evaluateExecution($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f80_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['execution_status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'execution_id' => $validated['execution_id'],
                'mcp_action' => $validated['mcp_action'],
                'total_cents' => $computed['total_cents'],
                'executed' => $computed['executed'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'NL AI execution record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'NL AI execution record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->evaluateExecution($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: (string) $computed['execution_status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'NL AI execution record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   execution_id: string,
     *   mcp_action: string,
     *   subtotal_cents: int,
     *   tax_rate_bps: int,
     *   auto_wire_payout_requested: bool,
     *   hitl_dual_approved: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $executionId = trim((string) ($payload['execution_id'] ?? ''));
        $mcpAction = trim((string) ($payload['mcp_action'] ?? ''));
        $subtotalCents = isset($payload['subtotal_cents']) && is_numeric($payload['subtotal_cents']) ? (int) $payload['subtotal_cents'] : -1;
        $taxRateBps = isset($payload['tax_rate_bps']) && is_numeric($payload['tax_rate_bps']) ? (int) $payload['tax_rate_bps'] : -1;
        $autoWirePayoutRequested = (bool) ($payload['auto_wire_payout_requested'] ?? false);
        $hitlDualApproved = (bool) ($payload['hitl_dual_approved'] ?? false);

        if ($autoWirePayoutRequested) {
            throw new ProdFeatureException(
                400,
                'AUTO_WIRE_PAYOUT_FORBIDDEN',
                'Autonomous wire payouts are strictly forbidden under R38 financial guardrails.',
                retryable: false,
            );
        }

        if (
            $executionId === ''
            || ! in_array($mcpAction, self::ALLOWED_MCP_ACTIONS, true)
            || $subtotalCents < 0
            || $taxRateBps < 0
            || $taxRateBps > 5000
        ) {
            throw new ProdFeatureException(
                400,
                'INVALID_AI_EXECUTION_INPUT',
                'execution_id, valid mcp_action, subtotal_cents >= 0, and tax_rate_bps in 0..5000 are required.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'execution_id' => $executionId,
            'mcp_action' => $mcpAction,
            'subtotal_cents' => $subtotalCents,
            'tax_rate_bps' => $taxRateBps,
            'auto_wire_payout_requested' => false,
            'hitl_dual_approved' => $hitlDualApproved,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   execution_id: string,
     *   mcp_action: string,
     *   subtotal_cents: int,
     *   tax_rate_bps: int,
     *   auto_wire_payout_requested: bool,
     *   hitl_dual_approved: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function evaluateExecution(array $validated, string $tenantId, bool $degraded): array
    {
        $taxCents = intdiv($validated['subtotal_cents'] * $validated['tax_rate_bps'], 10000);
        $totalCents = $validated['subtotal_cents'] + $taxCents;

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'execution_status' => 'degraded_deterministic_draft_only',
                'execution_id' => $validated['execution_id'],
                'mcp_action' => $validated['mcp_action'],
                'subtotal_cents' => $validated['subtotal_cents'],
                'tax_rate_bps' => $validated['tax_rate_bps'],
                'tax_cents' => $taxCents,
                'total_cents' => $totalCents,
                'deterministic_tax_math' => true,
                'executed' => false,
                'hitl_approval_required' => false,
                'hitl_dual_approved' => $validated['hitl_dual_approved'],
                'no_auto_wire_payout' => true,
                'dual_approval_above_usd' => self::DUAL_APPROVAL_ABOVE_USD,
                'degraded_fallback_used' => true,
                'execution_sha256' => hash('sha256', $tenantId . '|' . $validated['execution_id'] . '|' . $validated['mcp_action'] . '|' . $totalCents . '|degraded_draft'),
            ];
        }

        $requiresHitl = $totalCents > self::DUAL_APPROVAL_THRESHOLD_CENTS && ! $validated['hitl_dual_approved'];
        $executed = ! $requiresHitl;
        $status = $requiresHitl ? 'hitl_approval_required' : 'autonomous_action_executed';

        return [
            'contract_version' => $validated['contract_version'],
            'execution_status' => $status,
            'execution_id' => $validated['execution_id'],
            'mcp_action' => $validated['mcp_action'],
            'subtotal_cents' => $validated['subtotal_cents'],
            'tax_rate_bps' => $validated['tax_rate_bps'],
            'tax_cents' => $taxCents,
            'total_cents' => $totalCents,
            'deterministic_tax_math' => true,
            'executed' => $executed,
            'hitl_approval_required' => $requiresHitl,
            'hitl_dual_approved' => $validated['hitl_dual_approved'],
            'no_auto_wire_payout' => true,
            'dual_approval_above_usd' => self::DUAL_APPROVAL_ABOVE_USD,
            'degraded_fallback_used' => false,
            'execution_sha256' => hash('sha256', $tenantId . '|' . $validated['execution_id'] . '|' . $validated['mcp_action'] . '|' . $totalCents . '|' . $status),
        ];
    }
}
