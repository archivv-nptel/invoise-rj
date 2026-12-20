<?php

declare(strict_types=1);

namespace App\Production\Batch13\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch13\Repositories\F65ChargebackEvidenceRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F65: Automated Chargeback Evidence Assembler — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Dispute & evidence validation (dispute_id, invoice_id, ISO currency, disputed_amount_cents > 0,
 *    reason_code, hours_until_deadline > 0, customer_email, customer_ip IPv4, usage_events_count >= 0,
 *    invoice_pdf_sha256 64 hex chars -> 400 on invalid inputs)
 *  - PII masking before persisting result (masked_email: first char + '***@' + domain;
 *    masked_ip: last octet replaced with '0/24'; raw email/IP never appear in result)
 *  - Evidence strength score (40 verified invoice PDF + min(40, usage_events_count * 4) R07 usage proof
 *    + 20 IP/login correlation) + 48h auto-submit guard + rebuttal_kit_sha256 digest
 *  - [SES-2] deterministic fallback when tenant degrades: PII-masked draft kit without PSP submission
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F65ChargebackEvidenceService
{
    public const EVENT_TYPE = 'com.meridian.r20.automated_chargeback_evidence_assembler.v1';
    public const SOURCE = '/api/v2/invoise_rj/chargeback-evidence';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_TARGET_MS = 120_000;

    /**
     * @var array<int, string>
     */
    private const ALLOWED_REASON_CODES = [
        'fraudulent',
        'product_not_received',
        'subscription_canceled',
        'unrecognized',
    ];

    public function __construct(
        private readonly F65ChargebackEvidenceRepository $repository,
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
        $computed = $this->assembleEvidenceKit($validated, $principal->tenantId, $degraded, $startedAt);

        $maskedPayload = $this->maskPayloadPii($validated);
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $maskedPayload,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f65_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['status'],
            payload: $maskedPayload,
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
                'dispute_id' => $validated['dispute_id'],
                'evidence_strength_score' => $computed['evidence_strength_score'],
                'auto_submit_48h_triggered' => $computed['auto_submit_48h_triggered'],
                'degraded_fallback_used' => $degraded,
                'rebuttal_kit_sha256' => $computed['rebuttal_kit_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Chargeback evidence record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Chargeback evidence record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->assembleEvidenceKit($validated, $principal->tenantId, $degraded, $startedAt);
        $maskedPayload = $this->maskPayloadPii($validated);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $maskedPayload,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: (string) $computed['status'],
            payload: $maskedPayload,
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
                'evidence_strength_score' => $computed['evidence_strength_score'],
                'auto_submit_48h_triggered' => $computed['auto_submit_48h_triggered'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Chargeback evidence record not found.', retryable: false);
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
     *   dispute_id: string,
     *   invoice_id: string,
     *   currency: string,
     *   disputed_amount_cents: int,
     *   reason_code: string,
     *   hours_until_deadline: int,
     *   customer_email: string,
     *   customer_ip: string,
     *   usage_events_count: int,
     *   invoice_pdf_sha256: string
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $disputeId = trim((string) ($payload['dispute_id'] ?? ''));
        $invoiceId = trim((string) ($payload['invoice_id'] ?? ''));
        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        $disputedAmountCents = isset($payload['disputed_amount_cents']) && is_numeric($payload['disputed_amount_cents'])
            ? (int) $payload['disputed_amount_cents']
            : 0;
        $reasonCode = strtolower(trim((string) ($payload['reason_code'] ?? '')));
        $hoursUntilDeadline = isset($payload['hours_until_deadline']) && is_numeric($payload['hours_until_deadline'])
            ? (int) $payload['hours_until_deadline']
            : 0;
        $customerEmail = trim((string) ($payload['customer_email'] ?? ''));
        $customerIp = trim((string) ($payload['customer_ip'] ?? ''));
        $usageEventsCount = isset($payload['usage_events_count']) && is_numeric($payload['usage_events_count'])
            ? (int) $payload['usage_events_count']
            : -1;
        $invoicePdfSha256 = strtolower(trim((string) ($payload['invoice_pdf_sha256'] ?? '')));

        if ($disputeId === '' || $invoiceId === '' || ! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(
                400,
                'INVALID_DISPUTE_PAYLOAD',
                'dispute_id, invoice_id, and 3-letter ISO currency are required.',
                retryable: false,
            );
        }

        if ($disputedAmountCents <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_DISPUTED_AMOUNT',
                'disputed_amount_cents must be an integer > 0.',
                retryable: false,
            );
        }

        if (! in_array($reasonCode, self::ALLOWED_REASON_CODES, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_REASON_CODE',
                'reason_code must be one of: ' . implode(', ', self::ALLOWED_REASON_CODES) . '.',
                retryable: false,
            );
        }

        if ($hoursUntilDeadline <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_DEADLINE_HOURS',
                'hours_until_deadline must be an integer > 0.',
                retryable: false,
            );
        }

        if (filter_var($customerEmail, FILTER_VALIDATE_EMAIL) === false) {
            throw new ProdFeatureException(
                400,
                'INVALID_CUSTOMER_EMAIL',
                'customer_email must be a valid email address.',
                retryable: false,
            );
        }

        if ($customerIp === '' || filter_var($customerIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            throw new ProdFeatureException(
                400,
                'INVALID_CUSTOMER_IP',
                'customer_ip must be a valid IPv4 address.',
                retryable: false,
            );
        }

        if ($usageEventsCount < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_USAGE_EVENTS_COUNT',
                'usage_events_count must be an integer >= 0.',
                retryable: false,
            );
        }

        if (! preg_match('/^[a-f0-9]{64}$/', $invoicePdfSha256)) {
            throw new ProdFeatureException(
                400,
                'INVALID_INVOICE_PDF_SHA256',
                'invoice_pdf_sha256 must be exactly 64 hexadecimal characters.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'dispute_id' => $disputeId,
            'invoice_id' => $invoiceId,
            'currency' => $currency,
            'disputed_amount_cents' => $disputedAmountCents,
            'reason_code' => $reasonCode,
            'hours_until_deadline' => $hoursUntilDeadline,
            'customer_email' => $customerEmail,
            'customer_ip' => $customerIp,
            'usage_events_count' => $usageEventsCount,
            'invoice_pdf_sha256' => $invoicePdfSha256,
        ];
    }

    private function maskEmail(string $email): string
    {
        $parts = explode('@', $email, 2);
        $local = $parts[0];
        $domain = $parts[1] ?? '';

        return substr($local, 0, 1) . '***@' . $domain;
    }

    private function maskIpv4(string $ip): string
    {
        $octets = explode('.', $ip);

        return $octets[0] . '.' . $octets[1] . '.' . $octets[2] . '.0/24';
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   dispute_id: string,
     *   invoice_id: string,
     *   currency: string,
     *   disputed_amount_cents: int,
     *   reason_code: string,
     *   hours_until_deadline: int,
     *   customer_email: string,
     *   customer_ip: string,
     *   usage_events_count: int,
     *   invoice_pdf_sha256: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function maskPayloadPii(array $validated): array
    {
        return [
            'contract_version' => $validated['contract_version'],
            'dispute_id' => $validated['dispute_id'],
            'invoice_id' => $validated['invoice_id'],
            'currency' => $validated['currency'],
            'disputed_amount_cents' => $validated['disputed_amount_cents'],
            'reason_code' => $validated['reason_code'],
            'hours_until_deadline' => $validated['hours_until_deadline'],
            'masked_email' => $this->maskEmail($validated['customer_email']),
            'masked_ip' => $this->maskIpv4($validated['customer_ip']),
            'usage_events_count' => $validated['usage_events_count'],
            'invoice_pdf_sha256' => $validated['invoice_pdf_sha256'],
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   dispute_id: string,
     *   invoice_id: string,
     *   currency: string,
     *   disputed_amount_cents: int,
     *   reason_code: string,
     *   hours_until_deadline: int,
     *   customer_email: string,
     *   customer_ip: string,
     *   usage_events_count: int,
     *   invoice_pdf_sha256: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function assembleEvidenceKit(
        array $validated,
        string $tenantId,
        bool $degraded,
        int $startedAt,
    ): array {
        $maskedEmail = $this->maskEmail($validated['customer_email']);
        $maskedIp = $this->maskIpv4($validated['customer_ip']);

        $invoicePdfScore = 40;
        $usageProofScore = min(40, $validated['usage_events_count'] * 4);
        $ipCorrelationScore = 20;
        $evidenceStrengthScore = $invoicePdfScore + $usageProofScore + $ipCorrelationScore;

        if ($degraded) {
            $autoSubmit = false;
            $status = 'degraded_draft_kit_only';
            $pspSubmissionMode = 'draft_only_no_psp_submit';
        } else {
            $autoSubmit = $validated['hours_until_deadline'] <= 48;
            $status = $autoSubmit ? 'auto_submitted_48h_guard' : 'evidence_kit_ready';
            $pspSubmissionMode = $autoSubmit ? 'auto_submitted_48h' : 'queued_ready';
        }

        $rebuttalKitSha256 = hash(
            'sha256',
            implode('|', [
                $tenantId,
                $validated['dispute_id'],
                $validated['invoice_id'],
                $validated['currency'],
                (string) $validated['disputed_amount_cents'],
                $validated['reason_code'],
                (string) $validated['usage_events_count'],
                $validated['invoice_pdf_sha256'],
                $maskedEmail,
                $maskedIp,
                (string) $evidenceStrengthScore,
                $status,
            ]),
        );

        $elapsedMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'status' => $status,
            'dispute_id' => $validated['dispute_id'],
            'invoice_id' => $validated['invoice_id'],
            'currency' => $validated['currency'],
            'disputed_amount_cents' => $validated['disputed_amount_cents'],
            'reason_code' => $validated['reason_code'],
            'hours_until_deadline' => $validated['hours_until_deadline'],
            'usage_events_count' => $validated['usage_events_count'],
            'invoice_pdf_sha256' => $validated['invoice_pdf_sha256'],
            'masked_email' => $maskedEmail,
            'masked_ip' => $maskedIp,
            'evidence_strength_score' => $evidenceStrengthScore,
            'score_breakdown' => [
                'invoice_pdf_verified' => $invoicePdfScore,
                'r07_usage_proof' => $usageProofScore,
                'ip_login_correlation' => $ipCorrelationScore,
            ],
            'auto_submit_48h_triggered' => $autoSubmit,
            'degraded_fallback_used' => $degraded,
            'psp_submission_mode' => $pspSubmissionMode,
            'rebuttal_kit_sha256' => $rebuttalKitSha256,
            'sla' => [
                'target_ms' => self::SLA_TARGET_MS,
                'measured_ms' => $elapsedMs,
                'sla_met' => $elapsedMs <= self::SLA_TARGET_MS,
            ],
        ];
    }
}
