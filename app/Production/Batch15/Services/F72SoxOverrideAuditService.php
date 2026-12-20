<?php

declare(strict_types=1);

namespace App\Production\Batch15\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Repositories\F72SoxOverrideAuditRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F72: SOX/SOC1 Immutable Billing-Override Audit — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - SOX 404 Dual-Approval Gate rejecting self-approval unless break_glass_urgent is true
 *  - Chained SHA-256 WORM event log linked via prior_worm_hash (default 'genesis')
 *  - [SES-2] deterministic fallback when tenant degrades: local WORM staging
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F72SoxOverrideAuditService
{
    public const EVENT_TYPE = 'com.meridian.r20.sox_soc1_immutable_billing_override_audit.v1';
    public const SOURCE = '/api/v2/invoise_rj/sox-soc1-immutable-billing-override-audit';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /** @var list<string> */
    private const VALID_REASON_CODES = [
        'credit_memo',
        'write_off',
        'rate_adjustment',
        'urgent_credit',
    ];

    public function __construct(
        private readonly F72SoxOverrideAuditRepository $repository,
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
        $computed = $this->computeAuditRecord($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f72_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['audit_status'],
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
                'override_id' => $validated['override_id'],
                'worm_entry_hash' => $computed['worm_entry_hash'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'SOX override audit record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'SOX override audit record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeAuditRecord($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['audit_status'],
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
                'worm_entry_hash' => $computed['worm_entry_hash'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'SOX override audit record not found.', retryable: false);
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
     *   override_id: string,
     *   invoice_id: string,
     *   currency: string,
     *   override_amount_cents: int,
     *   requester_id: string,
     *   approver_id: string,
     *   reason_code: string,
     *   break_glass_urgent: bool,
     *   prior_worm_hash: string
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $overrideId = trim((string) ($payload['override_id'] ?? ''));
        $invoiceId = trim((string) ($payload['invoice_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $overrideAmountCents = isset($payload['override_amount_cents']) && is_numeric($payload['override_amount_cents'])
            ? (int) $payload['override_amount_cents']
            : 0;
        $requesterId = trim((string) ($payload['requester_id'] ?? ''));
        $approverId = trim((string) ($payload['approver_id'] ?? ''));
        $reasonCode = trim((string) ($payload['reason_code'] ?? ''));
        $breakGlassUrgent = (bool) ($payload['break_glass_urgent'] ?? false);
        $rawPriorHash = trim((string) ($payload['prior_worm_hash'] ?? ''));
        $priorWormHash = $rawPriorHash !== '' ? $rawPriorHash : 'genesis';

        if (
            $overrideId === ''
            || $invoiceId === ''
            || ! preg_match('/^[A-Z]{3}$/', $currency)
            || $overrideAmountCents === 0
            || $requesterId === ''
            || $approverId === ''
            || ! in_array($reasonCode, self::VALID_REASON_CODES, true)
        ) {
            throw new ProdFeatureException(
                400,
                'INVALID_OVERRIDE_INPUT',
                'override_id, invoice_id, 3-letter currency, non-zero override_amount_cents, requester_id, approver_id, and valid reason_code are required.',
                retryable: false,
            );
        }

        if ($requesterId === $approverId && ! $breakGlassUrgent) {
            throw new ProdFeatureException(
                400,
                'DUAL_APPROVAL_REQUIRED',
                'SOX 404 dual-approval gate prohibits self-approval unless break_glass_urgent is true.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'override_id' => $overrideId,
            'invoice_id' => $invoiceId,
            'currency' => $currency,
            'override_amount_cents' => $overrideAmountCents,
            'requester_id' => $requesterId,
            'approver_id' => $approverId,
            'reason_code' => $reasonCode,
            'break_glass_urgent' => $breakGlassUrgent,
            'prior_worm_hash' => $priorWormHash,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   override_id: string,
     *   invoice_id: string,
     *   currency: string,
     *   override_amount_cents: int,
     *   requester_id: string,
     *   approver_id: string,
     *   reason_code: string,
     *   break_glass_urgent: bool,
     *   prior_worm_hash: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeAuditRecord(array $validated, string $tenantId, bool $degraded): array
    {
        $dualSigned = $validated['requester_id'] !== $validated['approver_id'];
        $breakGlassLogged = $validated['break_glass_urgent'];
        $wormEntryHash = hash(
            'sha256',
            $validated['prior_worm_hash']
            . '|' . $tenantId
            . '|' . $validated['override_id']
            . '|' . $validated['invoice_id']
            . '|' . $validated['override_amount_cents']
            . '|' . $validated['requester_id']
            . '|' . $validated['approver_id'],
        );

        $status = $degraded
            ? 'degraded_worm_staged'
            : ($breakGlassLogged ? 'break_glass_override_logged' : 'worm_dual_approved');

        return [
            'contract_version' => $validated['contract_version'],
            'audit_status' => $status,
            'override_id' => $validated['override_id'],
            'invoice_id' => $validated['invoice_id'],
            'currency' => $validated['currency'],
            'override_amount_cents' => $validated['override_amount_cents'],
            'requester_id' => $validated['requester_id'],
            'approver_id' => $validated['approver_id'],
            'reason_code' => $validated['reason_code'],
            'dual_signed' => $dualSigned,
            'break_glass_logged' => $breakGlassLogged,
            'sox_404_compliant' => true,
            'prior_worm_hash' => $validated['prior_worm_hash'],
            'worm_entry_hash' => $wormEntryHash,
        ];
    }
}
