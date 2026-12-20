<?php

declare(strict_types=1);

namespace App\Production\Batch11\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Repositories\F54ClientPoDisputePortalRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F54: Enterprise Client PO & Dispute Portal — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Scoped magic-link/SSO expiry check (magic_link_expires_at > time() -> else 400 PORTAL_TOKEN_EXPIRED)
 *  - Self-serve PO / W-9 document verification & anti-abuse line-dispute approval gate
 *  - HMAC-SHA256 portal_receipt_hmac emission for tamper-evident portal submissions
 *  - [SES-2] deterministic fallback when tenant degrades: manual AR support ticket without auto-triage
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F54ClientPoDisputePortalService
{
    public const EVENT_TYPE = 'com.meridian.r20.enterprise_client_po_dispute_portal.v1';
    public const SOURCE = '/api/v2/invoise_rj/client-po-dispute-portal';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /** @var list<string> */
    private const ALLOWED_SCOPES = ['po_upload', 'w9_tax_doc', 'line_dispute'];

    private const FINANCE_APPROVAL_THRESHOLD_CENTS = 50000;
    private const MIN_AUTO_TRIAGE_REASON_LENGTH = 15;

    public function __construct(
        private readonly F54ClientPoDisputePortalRepository $repository,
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
        $computed = $this->evaluatePortalSubmission($validated, $principal->tenantId, $degraded, $secret);
        $status = (string) $computed['status'];

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f54_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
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
                'invoice_id' => $validated['invoice_id'],
                'portal_scope' => $validated['portal_scope'],
                'requires_finance_approval' => $computed['requires_finance_approval'],
                'portal_receipt_hmac' => $computed['portal_receipt_hmac'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Client PO & dispute portal record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Client PO & dispute portal record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->evaluatePortalSubmission($validated, $principal->tenantId, $degraded, $secret);
        $status = (string) $computed['status'];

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
            status: $status,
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
                'requires_finance_approval' => $computed['requires_finance_approval'],
                'portal_receipt_hmac' => $computed['portal_receipt_hmac'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Client PO & dispute portal record not found.', retryable: false);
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
     *   invoice_id: string,
     *   portal_scope: string,
     *   magic_link_expires_at: int,
     *   invoice_total_cents: int,
     *   currency: string,
     *   po_number: ?string,
     *   disputed_line_id: ?string,
     *   disputed_amount_cents: int,
     *   dispute_reason: ?string
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $invoiceId = trim((string) ($payload['invoice_id'] ?? ''));
        if ($invoiceId === '') {
            throw new ProdFeatureException(400, 'INVALID_INVOICE_ID', 'invoice_id is required.', retryable: false);
        }

        $portalScope = strtolower(trim((string) ($payload['portal_scope'] ?? '')));
        if (! in_array($portalScope, self::ALLOWED_SCOPES, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_PORTAL_SCOPE',
                'portal_scope must be one of: po_upload, w9_tax_doc, line_dispute.',
                retryable: false,
            );
        }

        $expiresRaw = $payload['magic_link_expires_at'] ?? null;
        if (! is_numeric($expiresRaw) || (int) $expiresRaw <= time()) {
            throw new ProdFeatureException(
                400,
                'PORTAL_TOKEN_EXPIRED',
                'magic_link_expires_at must be a future Unix timestamp.',
                retryable: false,
            );
        }
        $magicLinkExpiresAt = (int) $expiresRaw;

        $invoiceTotalRaw = $payload['invoice_total_cents'] ?? null;
        if (! is_numeric($invoiceTotalRaw) || (int) $invoiceTotalRaw <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_INVOICE_TOTAL',
                'invoice_total_cents must be an integer greater than 0.',
                retryable: false,
            );
        }
        $invoiceTotalCents = (int) $invoiceTotalRaw;

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO code.', retryable: false);
        }

        $poRaw = $payload['po_number'] ?? null;
        $poNumber = ($poRaw === null || trim((string) $poRaw) === '') ? null : trim((string) $poRaw);
        if ($portalScope === 'po_upload' && $poNumber === null) {
            throw new ProdFeatureException(400, 'MISSING_PO_NUMBER', 'po_number is required when portal_scope is po_upload.', retryable: false);
        }

        $disputedLineRaw = $payload['disputed_line_id'] ?? null;
        $disputedLineId = ($disputedLineRaw === null || trim((string) $disputedLineRaw) === '') ? null : trim((string) $disputedLineRaw);

        $disputeReasonRaw = $payload['dispute_reason'] ?? null;
        $disputeReason = ($disputeReasonRaw === null || trim((string) $disputeReasonRaw) === '') ? null : trim((string) $disputeReasonRaw);

        $disputedAmountRaw = $payload['disputed_amount_cents'] ?? null;
        $disputedAmountCents = 0;

        if ($portalScope === 'line_dispute') {
            if ($disputedLineId === null) {
                throw new ProdFeatureException(400, 'MISSING_DISPUTED_LINE_ID', 'disputed_line_id is required when portal_scope is line_dispute.', retryable: false);
            }
            if (! is_numeric($disputedAmountRaw) || (int) $disputedAmountRaw < 0) {
                throw new ProdFeatureException(400, 'INVALID_DISPUTED_AMOUNT', 'disputed_amount_cents must be an integer >= 0 when portal_scope is line_dispute.', retryable: false);
            }
            $disputedAmountCents = (int) $disputedAmountRaw;
            if ($disputedAmountCents > $invoiceTotalCents) {
                throw new ProdFeatureException(
                    400,
                    'DISPUTE_EXCEEDS_INVOICE',
                    'disputed_amount_cents cannot exceed invoice_total_cents.',
                    retryable: false,
                );
            }
            if ($disputeReason === null) {
                throw new ProdFeatureException(400, 'MISSING_DISPUTE_REASON', 'dispute_reason is required when portal_scope is line_dispute.', retryable: false);
            }
        } elseif ($disputedAmountRaw !== null) {
            if (! is_numeric($disputedAmountRaw) || (int) $disputedAmountRaw < 0) {
                throw new ProdFeatureException(400, 'INVALID_DISPUTED_AMOUNT', 'disputed_amount_cents must be an integer >= 0.', retryable: false);
            }
            $disputedAmountCents = (int) $disputedAmountRaw;
            if ($disputedAmountCents > $invoiceTotalCents) {
                throw new ProdFeatureException(
                    400,
                    'DISPUTE_EXCEEDS_INVOICE',
                    'disputed_amount_cents cannot exceed invoice_total_cents.',
                    retryable: false,
                );
            }
        }

        return [
            'contract_version' => $contractVersion,
            'invoice_id' => $invoiceId,
            'portal_scope' => $portalScope,
            'magic_link_expires_at' => $magicLinkExpiresAt,
            'invoice_total_cents' => $invoiceTotalCents,
            'currency' => $currency,
            'po_number' => $poNumber,
            'disputed_line_id' => $disputedLineId,
            'disputed_amount_cents' => $disputedAmountCents,
            'dispute_reason' => $disputeReason,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   invoice_id: string,
     *   portal_scope: string,
     *   magic_link_expires_at: int,
     *   invoice_total_cents: int,
     *   currency: string,
     *   po_number: ?string,
     *   disputed_line_id: ?string,
     *   disputed_amount_cents: int,
     *   dispute_reason: ?string
     * }  $validated
     * @return array<string, mixed>
     */
    private function evaluatePortalSubmission(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
    ): array {
        $portalScope = $validated['portal_scope'];
        $invoiceTotalCents = $validated['invoice_total_cents'];
        $disputedAmountCents = $portalScope === 'line_dispute' ? $validated['disputed_amount_cents'] : 0;
        $undisputedCollectibleCents = $invoiceTotalCents - $disputedAmountCents;
        $manualTicketId = null;

        if ($degraded) {
            $requiresFinanceApproval = true;
            $status = 'degraded_manual_ticket';
            $manualTicketId = 'ar_tkt_' . substr(hash('sha256', $tenantId . '|' . $validated['invoice_id'] . '|' . $portalScope), 0, 12);
        } elseif ($portalScope === 'line_dispute') {
            $disputeReason = (string) $validated['dispute_reason'];
            $requiresFinanceApproval = $disputedAmountCents >= self::FINANCE_APPROVAL_THRESHOLD_CENTS
                || strlen($disputeReason) < self::MIN_AUTO_TRIAGE_REASON_LENGTH;
            $status = $requiresFinanceApproval ? 'pending_finance_approval' : 'dispute_auto_triaged';
        } else {
            $requiresFinanceApproval = false;
            $status = 'portal_document_verified';
        }

        $receiptPayload = (string) json_encode([
            'tenant_id' => $tenantId,
            'invoice_id' => $validated['invoice_id'],
            'portal_scope' => $portalScope,
            'status' => $status,
            'invoice_total_cents' => $invoiceTotalCents,
            'disputed_amount_cents' => $disputedAmountCents,
            'undisputed_collectible_cents' => $undisputedCollectibleCents,
            'requires_finance_approval' => $requiresFinanceApproval,
            'po_number' => $validated['po_number'],
            'disputed_line_id' => $validated['disputed_line_id'],
            'degraded_fallback_used' => $degraded,
        ], JSON_UNESCAPED_SLASHES);

        $portalReceiptHmac = hash_hmac('sha256', $receiptPayload, $secret);

        return [
            'contract_version' => $validated['contract_version'],
            'invoice_id' => $validated['invoice_id'],
            'portal_scope' => $portalScope,
            'status' => $status,
            'currency' => $validated['currency'],
            'invoice_total_cents' => $invoiceTotalCents,
            'disputed_amount_cents' => $disputedAmountCents,
            'undisputed_collectible_cents' => $undisputedCollectibleCents,
            'requires_finance_approval' => $requiresFinanceApproval,
            'po_number' => $validated['po_number'],
            'disputed_line_id' => $validated['disputed_line_id'],
            'dispute_reason' => $validated['dispute_reason'],
            'manual_ar_ticket_id' => $manualTicketId,
            'portal_receipt_hmac' => $portalReceiptHmac,
            'degraded_fallback_used' => $degraded,
        ];
    }
}
