<?php

declare(strict_types=1);

namespace App\Production\Batch11\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch11\Repositories\F53VirtualIbanReconcilerRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F53: Virtual-IBAN & ACH Lockbox Auto-Reconciler — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Read-only OpenBanking remittance validation (bank_feed_tx_id, virtual_iban_or_ach_ref, currency, remittance_amount_cents, remittance_reference, open_invoices)
 *  - Exact + fuzzy normalized reference matching, partial-wire/overpayment clearance, and ambiguity human-review queue
 *  - [SES-2] deterministic fallback when tenant degrades: queues remittance directly for human review without auto-clearing
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F53VirtualIbanReconcilerService
{
    public const EVENT_TYPE = 'com.meridian.r20.virtual_iban_ach_lockbox_auto_reconciler.v1';
    public const SOURCE = '/api/v2/invoise_rj/virtual-iban-reconciler';
    public const CONTRACT_VERSION = 'internal.core.v1';

    public function __construct(
        private readonly F53VirtualIbanReconcilerRepository $repository,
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
        $computed = $this->reconcileRemittance($validated, $principal->tenantId, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f53_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['open_invoices'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'bank_feed_tx_id' => $validated['bank_feed_tx_id'],
                'matched_invoice_id' => $computed['matched_invoice_id'],
                'cleared_cents' => $computed['cleared_cents'],
                'requires_human_review' => $computed['requires_human_review'],
                'degraded_fallback_used' => $degraded,
                'reconciliation_sha256' => $computed['reconciliation_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Virtual-IBAN reconciliation record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Virtual-IBAN reconciliation record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->reconcileRemittance($validated, $principal->tenantId, $degraded);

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
            status: (string) $computed['status'],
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
                'matched_invoice_id' => $computed['matched_invoice_id'],
                'cleared_cents' => $computed['cleared_cents'],
                'requires_human_review' => $computed['requires_human_review'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Virtual-IBAN reconciliation record not found.', retryable: false);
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
     *   bank_feed_tx_id: string,
     *   virtual_iban_or_ach_ref: string,
     *   currency: string,
     *   remittance_amount_cents: int,
     *   remittance_reference: string,
     *   open_invoices: list<array{invoice_id: string, reference_code: string, balance_due_cents: int}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $bankFeedTxId = trim((string) ($payload['bank_feed_tx_id'] ?? ''));
        if ($bankFeedTxId === '') {
            throw new ProdFeatureException(400, 'INVALID_BANK_FEED_TX_ID', 'bank_feed_tx_id is required.', retryable: false);
        }

        $virtualIbanOrAchRef = trim((string) ($payload['virtual_iban_or_ach_ref'] ?? ''));
        if ($virtualIbanOrAchRef === '') {
            throw new ProdFeatureException(400, 'INVALID_VIRTUAL_IBAN_OR_ACH_REF', 'virtual_iban_or_ach_ref is required.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO code.', retryable: false);
        }

        $remittanceAmountCents = isset($payload['remittance_amount_cents']) && is_numeric($payload['remittance_amount_cents'])
            ? (int) $payload['remittance_amount_cents']
            : 0;
        if ($remittanceAmountCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_REMITTANCE_AMOUNT', 'remittance_amount_cents must be an integer greater than 0.', retryable: false);
        }

        $remittanceReference = trim((string) ($payload['remittance_reference'] ?? ''));
        if ($remittanceReference === '') {
            throw new ProdFeatureException(400, 'INVALID_REMITTANCE_REFERENCE', 'remittance_reference is required.', retryable: false);
        }

        $rawInvoices = $payload['open_invoices'] ?? null;
        if (! is_array($rawInvoices) || $rawInvoices === []) {
            throw new ProdFeatureException(400, 'MISSING_OPEN_INVOICES', 'open_invoices must be a non-empty list.', retryable: false);
        }

        $openInvoices = [];
        $seenIds = [];
        foreach ($rawInvoices as $raw) {
            if (! is_array($raw)) {
                throw new ProdFeatureException(400, 'INVALID_OPEN_INVOICE', 'Each open invoice must be an object.', retryable: false);
            }

            $invoiceId = trim((string) ($raw['invoice_id'] ?? ''));
            $referenceCode = trim((string) ($raw['reference_code'] ?? ''));
            $balanceDueCents = isset($raw['balance_due_cents']) && is_numeric($raw['balance_due_cents'])
                ? (int) $raw['balance_due_cents']
                : 0;

            if ($invoiceId === '' || $referenceCode === '' || $balanceDueCents <= 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_OPEN_INVOICE',
                    'Each open invoice requires non-empty invoice_id, reference_code, and balance_due_cents > 0.',
                    retryable: false,
                );
            }

            if (isset($seenIds[$invoiceId])) {
                throw new ProdFeatureException(400, 'DUPLICATE_INVOICE_ID', "Duplicate invoice_id: {$invoiceId}", retryable: false);
            }

            $seenIds[$invoiceId] = true;
            $openInvoices[] = [
                'invoice_id' => $invoiceId,
                'reference_code' => $referenceCode,
                'balance_due_cents' => $balanceDueCents,
            ];
        }

        return [
            'contract_version' => $contractVersion,
            'bank_feed_tx_id' => $bankFeedTxId,
            'virtual_iban_or_ach_ref' => $virtualIbanOrAchRef,
            'currency' => $currency,
            'remittance_amount_cents' => $remittanceAmountCents,
            'remittance_reference' => $remittanceReference,
            'open_invoices' => $openInvoices,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   bank_feed_tx_id: string,
     *   virtual_iban_or_ach_ref: string,
     *   currency: string,
     *   remittance_amount_cents: int,
     *   remittance_reference: string,
     *   open_invoices: list<array{invoice_id: string, reference_code: string, balance_due_cents: int}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function reconcileRemittance(
        array $validated,
        string $tenantId,
        bool $degraded,
    ): array {
        $normalizedRemittance = $this->normalizeReference($validated['remittance_reference']);
        $remittanceAmountCents = $validated['remittance_amount_cents'];

        if ($degraded) {
            $resultCore = [
                'contract_version' => $validated['contract_version'],
                'bank_feed_tx_id' => $validated['bank_feed_tx_id'],
                'virtual_iban_or_ach_ref' => $validated['virtual_iban_or_ach_ref'],
                'currency' => $validated['currency'],
                'remittance_amount_cents' => $remittanceAmountCents,
                'normalized_remittance_reference' => $normalizedRemittance,
                'status' => 'degraded_human_review',
                'degraded_fallback_used' => true,
                'requires_human_review' => true,
                'matched_invoice_id' => null,
                'match_score' => 0,
                'cleared_cents' => 0,
                'remaining_balance_cents' => null,
                'overpayment_cents' => 0,
                'partial_wire_cleared' => false,
                'candidate_scores' => [],
            ];

            $resultCore['reconciliation_sha256'] = hash('sha256', (string) json_encode([
                'tenant_id' => $tenantId,
                'result' => $resultCore,
            ], JSON_UNESCAPED_SLASHES));

            return $resultCore;
        }

        $scoredCandidates = [];
        $topScore = -1;

        foreach ($validated['open_invoices'] as $invoice) {
            $normalizedInvoice = $this->normalizeReference($invoice['reference_code']);
            $score = 0;

            if ($normalizedRemittance !== '' && $normalizedRemittance === $normalizedInvoice) {
                $score = 100;
            } elseif (
                $normalizedRemittance !== ''
                && $normalizedInvoice !== ''
                && (str_contains($normalizedRemittance, $normalizedInvoice) || str_contains($normalizedInvoice, $normalizedRemittance))
            ) {
                $score = 85;
            }

            if ($invoice['balance_due_cents'] === $remittanceAmountCents) {
                $score += 10;
            }

            $scoredCandidates[] = [
                'invoice_id' => $invoice['invoice_id'],
                'reference_code' => $invoice['reference_code'],
                'normalized_reference' => $normalizedInvoice,
                'balance_due_cents' => $invoice['balance_due_cents'],
                'score' => $score,
            ];

            if ($score > $topScore) {
                $topScore = $score;
            }
        }

        $topCandidates = array_values(array_filter(
            $scoredCandidates,
            static fn (array $candidate): bool => $candidate['score'] === $topScore,
        ));

        if ($topScore >= 85 && count($topCandidates) === 1) {
            $matched = $topCandidates[0];
            $balanceDueCents = $matched['balance_due_cents'];
            $clearedCents = min($remittanceAmountCents, $balanceDueCents);
            $remainingBalanceCents = max(0, $balanceDueCents - $remittanceAmountCents);
            $overpaymentCents = max(0, $remittanceAmountCents - $balanceDueCents);
            $partialWireCleared = ($remittanceAmountCents < $balanceDueCents);

            $status = 'auto_reconciled';
            $requiresHumanReview = false;
            $matchedInvoiceId = $matched['invoice_id'];
        } else {
            $clearedCents = 0;
            $remainingBalanceCents = null;
            $overpaymentCents = 0;
            $partialWireCleared = false;

            $status = 'human_review_queue';
            $requiresHumanReview = true;
            $matchedInvoiceId = null;
        }

        $resultCore = [
            'contract_version' => $validated['contract_version'],
            'bank_feed_tx_id' => $validated['bank_feed_tx_id'],
            'virtual_iban_or_ach_ref' => $validated['virtual_iban_or_ach_ref'],
            'currency' => $validated['currency'],
            'remittance_amount_cents' => $remittanceAmountCents,
            'normalized_remittance_reference' => $normalizedRemittance,
            'status' => $status,
            'degraded_fallback_used' => false,
            'requires_human_review' => $requiresHumanReview,
            'matched_invoice_id' => $matchedInvoiceId,
            'match_score' => max(0, $topScore),
            'cleared_cents' => $clearedCents,
            'remaining_balance_cents' => $remainingBalanceCents,
            'overpayment_cents' => $overpaymentCents,
            'partial_wire_cleared' => $partialWireCleared,
            'candidate_scores' => $scoredCandidates,
        ];

        $resultCore['reconciliation_sha256'] = hash('sha256', (string) json_encode([
            'tenant_id' => $tenantId,
            'result' => $resultCore,
        ], JSON_UNESCAPED_SLASHES));

        return $resultCore;
    }

    private function normalizeReference(string $value): string
    {
        return strtoupper((string) preg_replace('/[^A-Z0-9]/i', '', $value));
    }
}
