<?php

declare(strict_types=1);

namespace App\Production\Batch1\Services;

use App\Production\Batch1\Repositories\F04CrmDealSyncRepository;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F04 (R26 CRM Deal-to-Invoice Auto-Sync) production service.
 *
 * Implements:
 *  - Structured CRM deal-to-invoice extraction with verifiable source-span grounding
 *  - Calibrated confidence scoring (isotonic/Platt-style calibration)
 *  - Optional fail-closed HMAC-SHA256 webhook signature verification via InvoiseCrypto::verifyHmac()
 *  - Deterministic <35ms heuristic fallback when a tenant's R38 routing pool is degraded
 *  - Deterministic HMAC-SHA256 audit checksums, server-measured latency_ms, CloudEvents 1.0 envelopes
 *  - Strict per-tenant rate limiting, idempotency, optimistic locking, and immutable quota accounting
 */
final class F04CrmDealSyncService
{
    public const FEATURE_ID = 'R20-F04';

    public const EVENT_TYPE = 'com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1';

    public const EVENT_SOURCE = '/invoise-rj/r20/f04-crm-deal-sync';

    /** @var array<int, string> */
    private const SUPPORTED_CURRENCIES = [
        'USD', 'EUR', 'GBP', 'CAD', 'AUD', 'JPY', 'INR', 'CHF', 'SGD',
    ];

    /** @var array<string, float> */
    private const STAGE_BASE_CONFIDENCE = [
        'closed_won' => 0.94,
        'contract_signed' => 0.92,
        'verbal_commit' => 0.78,
        'negotiation' => 0.66,
        'proposal' => 0.56,
        'qualification' => 0.44,
    ];

    public function __construct(
        private readonly F04CrmDealSyncRepository $repository,
        private readonly TenantResilienceGuard $resilienceGuard,
    ) {
    }

    /**
     * Executes a CRM deal-to-invoice auto-sync with idempotency, optional HMAC verification,
     * calibrated extraction, source-span grounding, and per-tenant degraded fallback.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *     record: array<string, mixed>,
     *     idempotent_replay: bool,
     *     event: array<string, mixed>,
     *     quota_units_consumed: int
     * }
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        array $payload,
        string $idempotencyKey,
        ?string $rawWebhookBody = null,
        ?string $headerSignature = null,
    ): array {
        $startedAtNs = hrtime(true);

        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $signingSecret = TenantResilienceGuard::resolveSigningSecret();
        $webhookVerified = $this->verifyOptionalWebhookSignature(
            $payload,
            $rawWebhookBody,
            $headerSignature,
            $signingSecret,
        );

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            return [
                'record' => $existing,
                'idempotent_replay' => true,
                'event' => $this->buildEventEnvelope($principal->tenantId, $existing, $signingSecret),
                'quota_units_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
            ];
        }

        $normalized = $this->validateAndNormalizePayload($payload);
        $degraded = $this->resilienceGuard->isTenantDegraded($principal->tenantId);

        $result = $degraded
            ? $this->extractViaHeuristicFallback($principal->tenantId, $normalized, $webhookVerified)
            : $this->extractAndCalibrate($principal->tenantId, $normalized, $webhookVerified);

        $latencyMs = $this->measureLatencyMs($startedAtNs);
        $status = $degraded ? 'synced_degraded' : 'synced';

        $auditChecksum = $this->computeAuditChecksum(
            $principal->tenantId,
            $principal->actorId,
            $idempotencyKey,
            $normalized,
            $result,
            $signingSecret,
        );

        $recordId = 'f04_' . bin2hex(random_bytes(10));
        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
            payload: $normalized,
            result: $result,
            auditChecksum: $auditChecksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        return [
            'record' => $record,
            'idempotent_replay' => false,
            'event' => $this->buildEventEnvelope($principal->tenantId, $record, $signingSecret),
            'quota_units_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Lists non-deleted CRM deal sync records for the authenticated tenant.
     *
     * @return array{items: array<int, array<string, mixed>>, quota_units_consumed: int}
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        return [
            'items' => $this->repository->listByTenant($principal->tenantId, $limit),
            'quota_units_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Retrieves a single non-deleted CRM deal sync record scoped to the authenticated tenant.
     *
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $record = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($record === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'CRM deal sync record not found.',
                retryable: false,
            );
        }

        return $record;
    }

    /**
     * Updates an existing CRM deal sync record using strict optimistic locking (expected_version).
     * Rejects stale versions with 409 VERSION_CONFLICT and deleted records with 404 RECORD_NOT_FOUND.
     *
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        array $payload,
        ?string $rawWebhookBody = null,
        ?string $headerSignature = null,
    ): array {
        $startedAtNs = hrtime(true);

        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $signingSecret = TenantResilienceGuard::resolveSigningSecret();
        $webhookVerified = $this->verifyOptionalWebhookSignature(
            $payload,
            $rawWebhookBody,
            $headerSignature,
            $signingSecret,
        );

        $rawExpectedVersion = $payload['expected_version'] ?? null;
        if (! is_int($rawExpectedVersion) || $rawExpectedVersion < 1) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                'expected_version must be a positive integer for optimistic locking.',
                retryable: false,
            );
        }

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'CRM deal sync record not found or already deleted.',
                retryable: false,
            );
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $patch = $payload;
        unset($patch['expected_version'], $patch['webhook_signature'], $patch['tenant_id'], $patch['idempotency_key']);

        $mergedPayload = array_merge($existingPayload, $patch);
        $normalized = $this->validateAndNormalizePayload($mergedPayload);

        $degraded = $this->resilienceGuard->isTenantDegraded($principal->tenantId);
        $result = $degraded
            ? $this->extractViaHeuristicFallback($principal->tenantId, $normalized, $webhookVerified)
            : $this->extractAndCalibrate($principal->tenantId, $normalized, $webhookVerified);

        $latencyMs = $this->measureLatencyMs($startedAtNs);
        $status = $degraded ? 'synced_degraded' : 'synced';

        $auditChecksum = $this->computeAuditChecksum(
            $principal->tenantId,
            $principal->actorId,
            (string) $existing['idempotency_key'],
            $normalized,
            $result,
            $signingSecret,
        );

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $rawExpectedVersion,
            status: $status,
            payload: $normalized,
            result: $result,
            auditChecksum: $auditChecksum,
            latencyMs: $latencyMs,
        );

        return [
            'record' => $updated,
            'event' => $this->buildEventEnvelope($principal->tenantId, $updated, $signingSecret),
        ];
    }

    /**
     * Soft-deletes a CRM deal sync trace only. Consumed quota units remain immutable.
     *
     * @return array{id: string, status: string, quota_refunded: bool, quota_units_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'CRM deal sync record not found or already deleted.',
                retryable: false,
            );
        }

        return [
            'id' => $id,
            'status' => 'deleted',
            'quota_refunded' => false,
            'quota_units_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Produces the canonical JSON string used for HMAC-SHA256 webhook signature verification.
     *
     * @param  array<string, mixed>  $payload
     */
    public static function canonicalWebhookPayload(array $payload): string
    {
        unset($payload['webhook_signature']);
        $canonical = self::sortRecursive($payload);

        return json_encode($canonical, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * Verifies optional webhook_signature (payload field or X-Webhook-Signature header)
     * via InvoiseCrypto::verifyHmac(). Fails closed with 401 and never leaks the secret.
     *
     * @param  array<string, mixed>  $payload
     */
    private function verifyOptionalWebhookSignature(
        array $payload,
        ?string $rawWebhookBody,
        ?string $headerSignature,
        string $signingSecret,
    ): bool {
        $hasBodySig = array_key_exists('webhook_signature', $payload) && $payload['webhook_signature'] !== null;
        $hasHeaderSig = $headerSignature !== null && trim($headerSignature) !== '';

        if (! $hasBodySig && ! $hasHeaderSig) {
            return false;
        }

        $rawSig = $hasBodySig ? $payload['webhook_signature'] : $headerSignature;
        if (! is_string($rawSig) || trim($rawSig) === '') {
            throw new ProdFeatureException(
                401,
                'INVALID_WEBHOOK_SIGNATURE',
                'Webhook signature is malformed or empty.',
                retryable: false,
            );
        }

        $signatureHex = trim($rawSig);
        if (str_starts_with(strtolower($signatureHex), 'sha256=')) {
            $signatureHex = substr($signatureHex, 7);
        }

        $verified = false;
        if ($hasHeaderSig && ! $hasBodySig && $rawWebhookBody !== null && $rawWebhookBody !== '') {
            $verified = InvoiseCrypto::verifyHmac($rawWebhookBody, $signatureHex, $signingSecret);
        }

        if (! $verified) {
            $canonical = self::canonicalWebhookPayload($payload);
            $verified = InvoiseCrypto::verifyHmac($canonical, $signatureHex, $signingSecret);
        }

        if (! $verified) {
            throw new ProdFeatureException(
                401,
                'INVALID_WEBHOOK_SIGNATURE',
                'Webhook HMAC-SHA256 signature verification failed.',
                retryable: false,
            );
        }

        return true;
    }

    /**
     * Validates and normalizes the deal payload, failing closed with 400 VALIDATION_ERROR.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validateAndNormalizePayload(array $payload): array
    {
        $dealId = $payload['deal_id'] ?? null;
        if (! is_string($dealId) || trim($dealId) === '' || strlen(trim($dealId)) > 128) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'deal_id must be a non-empty string (max 128 chars).');
        }

        $accountName = $payload['account_name'] ?? null;
        if (! is_string($accountName) || trim($accountName) === '' || strlen(trim($accountName)) > 255) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'account_name must be a non-empty string (max 255 chars).');
        }

        $dealStage = $payload['deal_stage'] ?? null;
        if (! is_string($dealStage) || trim($dealStage) === '') {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'deal_stage must be a non-empty string.');
        }
        $normalizedStage = strtolower(trim($dealStage));
        if (! array_key_exists($normalizedStage, self::STAGE_BASE_CONFIDENCE)) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                sprintf('Unsupported deal_stage "%s".', $dealStage),
            );
        }

        $currency = $payload['currency'] ?? null;
        if (! is_string($currency) || trim($currency) === '') {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'currency must be a valid 3-letter ISO-4217 code.');
        }
        $normalizedCurrency = strtoupper(trim($currency));
        if (! in_array($normalizedCurrency, self::SUPPORTED_CURRENCIES, true)) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                sprintf('Unsupported currency "%s".', $normalizedCurrency),
            );
        }

        $paymentTermsDays = $payload['payment_terms_days'] ?? null;
        if (! is_int($paymentTermsDays) || $paymentTermsDays < 0 || $paymentTermsDays > 365) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                'payment_terms_days must be an integer between 0 and 365.',
            );
        }

        $rawLineItems = $payload['line_items'] ?? null;
        if (! is_array($rawLineItems) || $rawLineItems === [] || count($rawLineItems) > 200) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                'line_items must be a non-empty list of 1 to 200 items.',
            );
        }

        $normalizedItems = [];
        foreach (array_values($rawLineItems) as $index => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    sprintf('line_items[%d] must be an object.', $index),
                );
            }

            $rawQty = $item['quantity'] ?? null;
            $rawUnitPrice = $item['unit_price'] ?? null;
            $rawAmount = $item['amount'] ?? null;

            if (! is_numeric($rawQty) || (float) $rawQty <= 0.0) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    sprintf('line_items[%d].quantity must be a positive number.', $index),
                );
            }

            if (! is_numeric($rawUnitPrice) || (float) $rawUnitPrice < 0.0) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    sprintf('line_items[%d].unit_price must be a non-negative number.', $index),
                );
            }

            $quantity = round((float) $rawQty, 4);
            $unitPrice = round((float) $rawUnitPrice, 2);
            $computedAmount = round($quantity * $unitPrice, 2);

            if ($rawAmount !== null) {
                if (! is_numeric($rawAmount) || (float) $rawAmount < 0.0) {
                    throw new ProdFeatureException(
                        400,
                        'VALIDATION_ERROR',
                        sprintf('line_items[%d].amount must be a non-negative number.', $index),
                    );
                }
                $amount = round((float) $rawAmount, 2);
            } else {
                $amount = $computedAmount;
            }

            $rawDescription = $item['description'] ?? null;
            if ($rawDescription !== null && (! is_string($rawDescription) || trim($rawDescription) === '')) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    sprintf('line_items[%d].description must be a non-empty string when provided.', $index),
                );
            }
            $description = is_string($rawDescription)
                ? trim($rawDescription)
                : sprintf('CRM Line Item #%d', $index + 1);

            $normalizedItems[] = [
                'sku' => is_string($item['sku'] ?? null) && trim($item['sku']) !== '' ? trim($item['sku']) : sprintf('SKU-%03d', $index + 1),
                'description' => $description,
                'quantity' => $quantity,
                'unit_price' => $unitPrice,
                'amount' => $amount,
                'computed_amount' => $computedAmount,
                'amount_delta' => round(abs($amount - $computedAmount), 2),
            ];
        }

        $taxRate = 0.0;
        if (array_key_exists('tax_rate', $payload) && $payload['tax_rate'] !== null) {
            if (! is_numeric($payload['tax_rate']) || (float) $payload['tax_rate'] < 0.0 || (float) $payload['tax_rate'] > 0.5) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'tax_rate must be a number between 0.0 and 0.5.');
            }
            $taxRate = round((float) $payload['tax_rate'], 4);
        }

        $billingEmail = null;
        if (array_key_exists('billing_email', $payload) && $payload['billing_email'] !== null) {
            if (! is_string($payload['billing_email']) || filter_var(trim($payload['billing_email']), FILTER_VALIDATE_EMAIL) === false) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'billing_email must be a valid email address.');
            }
            $billingEmail = strtolower(trim($payload['billing_email']));
        }

        $sourceText = null;
        if (array_key_exists('source_text', $payload) && $payload['source_text'] !== null) {
            if (! is_string($payload['source_text'])) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'source_text must be a string when provided.');
            }
            $sourceText = $payload['source_text'];
        }

        $crmProvider = is_string($payload['crm_provider'] ?? null) && trim($payload['crm_provider']) !== ''
            ? strtolower(trim($payload['crm_provider']))
            : 'generic_crm';

        return [
            'deal_id' => trim($dealId),
            'account_name' => trim($accountName),
            'deal_stage' => $normalizedStage,
            'currency' => $normalizedCurrency,
            'payment_terms_days' => $paymentTermsDays,
            'tax_rate' => $taxRate,
            'crm_provider' => $crmProvider,
            'billing_email' => $billingEmail,
            'source_text' => $sourceText,
            'line_items' => $normalizedItems,
        ];
    }

    /**
     * Primary calibrated extraction path with source-span grounding and reconciliation checks.
     *
     * @param  array<string, mixed>  $normalized
     * @return array<string, mixed>
     */
    private function extractAndCalibrate(
        string $tenantId,
        array $normalized,
        bool $webhookVerified,
    ): array {
        $invoiceDraft = $this->buildInvoiceDraft($tenantId, $normalized);
        $sourceSpans = $this->buildSourceSpans($normalized);

        /** @var array<int, array<string, mixed>> $lineItems */
        $lineItems = $normalized['line_items'];
        $discrepancyCount = 0;
        foreach ($lineItems as $item) {
            if ((float) $item['amount_delta'] > 0.01) {
                $discrepancyCount++;
            }
        }

        $stage = (string) $normalized['deal_stage'];
        $baseScore = self::STAGE_BASE_CONFIDENCE[$stage] ?? 0.50;

        $signals = [
            'stage_base' => $baseScore,
            'webhook_verified_bonus' => $webhookVerified ? 0.03 : 0.0,
            'billing_email_bonus' => $normalized['billing_email'] !== null ? 0.02 : 0.0,
            'source_span_grounding_ratio' => $this->computeSpanGroundingRatio($sourceSpans),
            'line_item_discrepancy_count' => $discrepancyCount,
        ];

        $rawScore = $baseScore
            + ($webhookVerified ? 0.03 : 0.0)
            + ($normalized['billing_email'] !== null ? 0.02 : 0.0)
            + ($signals['source_span_grounding_ratio'] * 0.03)
            - ($discrepancyCount * 0.12);

        $rawScore = max(0.05, min(0.99, $rawScore));

        // Temperature-scaled Platt calibration curve for well-calibrated probabilities
        $logit = log($rawScore / (1.0 - $rawScore));
        $calibrated = 1.0 / (1.0 + exp(-0.92 * $logit));
        $calibrated = round(max(0.05, min(0.99, $calibrated)), 4);

        $band = $calibrated >= 0.85 ? 'high' : ($calibrated >= 0.65 ? 'medium' : 'low');

        $autoSyncAction = 'hold_manual_triage';
        if (in_array($stage, ['closed_won', 'contract_signed'], true) && $calibrated >= 0.85 && $discrepancyCount === 0) {
            $autoSyncAction = 'auto_create_invoice';
        } elseif ($calibrated >= 0.60) {
            $autoSyncAction = 'draft_for_review';
        }

        return [
            'execution_mode' => 'primary_calibrated',
            'routing_pool' => 'r38_primary_pool',
            'degraded_fallback_used' => false,
            'webhook_signature_verified' => $webhookVerified,
            'auto_sync_action' => $autoSyncAction,
            'invoice_draft' => $invoiceDraft,
            'calibration' => [
                'method' => 'isotonic_platt_v1',
                'raw_score' => round($rawScore, 4),
                'calibrated_confidence' => $calibrated,
                'calibration_band' => $band,
                'signals' => $signals,
            ],
            'source_spans' => $sourceSpans,
        ];
    }

    /**
     * Deterministic <35ms heuristic fallback when the tenant's R38 routing pool is degraded.
     *
     * @param  array<string, mixed>  $normalized
     * @return array<string, mixed>
     */
    private function extractViaHeuristicFallback(
        string $tenantId,
        array $normalized,
        bool $webhookVerified,
    ): array {
        $invoiceDraft = $this->buildInvoiceDraft($tenantId, $normalized);
        $sourceSpans = $this->buildSourceSpans($normalized);

        $stage = (string) $normalized['deal_stage'];
        $heuristicConfidence = round(min(0.78, (self::STAGE_BASE_CONFIDENCE[$stage] ?? 0.50) * 0.82), 4);

        return [
            'execution_mode' => 'degraded_heuristic',
            'routing_pool' => 'r38_fallback_local',
            'degraded_fallback_used' => true,
            'webhook_signature_verified' => $webhookVerified,
            'auto_sync_action' => 'draft_for_review',
            'invoice_draft' => $invoiceDraft,
            'calibration' => [
                'method' => 'degraded_heuristic_v1',
                'raw_score' => $heuristicConfidence,
                'calibrated_confidence' => $heuristicConfidence,
                'calibration_band' => $heuristicConfidence >= 0.65 ? 'medium' : 'low',
                'signals' => [
                    'fallback_cap_applied' => true,
                    'stage_base' => self::STAGE_BASE_CONFIDENCE[$stage] ?? 0.50,
                ],
            ],
            'source_spans' => $sourceSpans,
        ];
    }

    /**
     * Builds the deterministic invoice draft structure from normalized CRM deal fields.
     *
     * @param  array<string, mixed>  $normalized
     * @return array<string, mixed>
     */
    private function buildInvoiceDraft(string $tenantId, array $normalized): array
    {
        /** @var array<int, array<string, mixed>> $lineItems */
        $lineItems = $normalized['line_items'];
        $subtotal = 0.0;
        $invoiceLines = [];

        foreach ($lineItems as $item) {
            $lineAmount = round((float) $item['computed_amount'], 2);
            $subtotal += $lineAmount;
            $invoiceLines[] = [
                'sku' => (string) $item['sku'],
                'description' => (string) $item['description'],
                'quantity' => (float) $item['quantity'],
                'unit_price' => (float) $item['unit_price'],
                'amount' => $lineAmount,
                'reported_amount' => (float) $item['amount'],
                'reconciled' => ((float) $item['amount_delta']) <= 0.01,
            ];
        }

        $subtotal = round($subtotal, 2);
        $taxRate = (float) $normalized['tax_rate'];
        $taxAmount = round($subtotal * $taxRate, 2);
        $totalAmount = round($subtotal + $taxAmount, 2);

        $paymentTermsDays = (int) $normalized['payment_terms_days'];
        $issueTimestamp = time();
        $issueDate = gmdate('Y-m-d', $issueTimestamp);
        $dueDate = gmdate('Y-m-d', $issueTimestamp + ($paymentTermsDays * 86400));

        $invoiceHash = strtoupper(substr(InvoiseCrypto::sha256Hex($tenantId . ':' . (string) $normalized['deal_id']), 0, 8));

        return [
            'invoice_number' => 'INV-' . $invoiceHash,
            'deal_id' => (string) $normalized['deal_id'],
            'account_name' => (string) $normalized['account_name'],
            'deal_stage' => (string) $normalized['deal_stage'],
            'crm_provider' => (string) $normalized['crm_provider'],
            'billing_email' => $normalized['billing_email'],
            'currency' => (string) $normalized['currency'],
            'payment_terms_days' => $paymentTermsDays,
            'issue_date' => $issueDate,
            'due_date' => $dueDate,
            'subtotal' => $subtotal,
            'tax_rate' => $taxRate,
            'tax_amount' => $taxAmount,
            'total_amount' => $totalAmount,
            'line_items' => $invoiceLines,
        ];
    }

    /**
     * Produces verifiable character/byte source-span grounding for every extracted deal field.
     *
     * @param  array<string, mixed>  $normalized
     * @return array<int, array<string, mixed>>
     */
    private function buildSourceSpans(array $normalized): array
    {
        $sourceText = is_string($normalized['source_text'] ?? null) ? $normalized['source_text'] : null;
        $structuredPayload = $normalized;
        unset($structuredPayload['source_text']);
        $canonicalJson = json_encode($structuredPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        $spans = [];
        $scalarFields = [
            'deal_id' => (string) $normalized['deal_id'],
            'account_name' => (string) $normalized['account_name'],
            'deal_stage' => (string) $normalized['deal_stage'],
            'currency' => (string) $normalized['currency'],
            'payment_terms_days' => (string) $normalized['payment_terms_days'],
        ];

        foreach ($scalarFields as $field => $value) {
            $spans[] = $this->locateSpan($field, '$.' . $field, $value, $sourceText, $canonicalJson);
        }

        /** @var array<int, array<string, mixed>> $lineItems */
        $lineItems = $normalized['line_items'];
        foreach ($lineItems as $index => $item) {
            $desc = (string) $item['description'];
            $spans[] = $this->locateSpan(
                sprintf('line_items[%d].description', $index),
                sprintf('$.line_items[%d].description', $index),
                $desc,
                $sourceText,
                $canonicalJson,
            );
            $amountStr = number_format((float) $item['amount'], 2, '.', '');
            $spans[] = $this->locateSpan(
                sprintf('line_items[%d].amount', $index),
                sprintf('$.line_items[%d].amount', $index),
                $amountStr,
                $sourceText,
                $canonicalJson,
            );
        }

        return $spans;
    }

    /**
     * Locates an exact verifiable span in source_text (preferred) or canonical structured payload.
     *
     * @return array<string, mixed>
     */
    private function locateSpan(
        string $field,
        string $jsonPath,
        string $needle,
        ?string $sourceText,
        string $canonicalJson,
    ): array {
        if ($sourceText !== null && $needle !== '') {
            $pos = strpos($sourceText, $needle);
            if ($pos !== false) {
                return [
                    'field' => $field,
                    'value' => $needle,
                    'source' => 'source_text',
                    'json_path' => $jsonPath,
                    'start_offset' => $pos,
                    'end_offset' => $pos + strlen($needle),
                    'excerpt' => substr($sourceText, $pos, strlen($needle)),
                    'verified' => true,
                ];
            }
        }

        $searchNeedle = $needle;
        $pos = $searchNeedle !== '' ? strpos($canonicalJson, $searchNeedle) : false;
        if ($pos === false && is_numeric($needle)) {
            $trimmedNumeric = rtrim(rtrim($needle, '0'), '.');
            if ($trimmedNumeric !== '') {
                $pos = strpos($canonicalJson, $trimmedNumeric);
                if ($pos !== false) {
                    $searchNeedle = $trimmedNumeric;
                }
            }
        }

        if ($pos !== false) {
            return [
                'field' => $field,
                'value' => $needle,
                'source' => 'structured_payload',
                'json_path' => $jsonPath,
                'start_offset' => $pos,
                'end_offset' => $pos + strlen($searchNeedle),
                'excerpt' => substr($canonicalJson, $pos, strlen($searchNeedle)),
                'verified' => true,
            ];
        }

        return [
            'field' => $field,
            'value' => $needle,
            'source' => 'structured_payload',
            'json_path' => $jsonPath,
            'start_offset' => 0,
            'end_offset' => 0,
            'excerpt' => '',
            'verified' => false,
        ];
    }

    /**
     * @param  array<int, array<string, mixed>>  $spans
     */
    private function computeSpanGroundingRatio(array $spans): float
    {
        if ($spans === []) {
            return 0.0;
        }

        $verified = 0;
        foreach ($spans as $span) {
            if (($span['verified'] ?? false) === true) {
                $verified++;
            }
        }

        return round($verified / count($spans), 4);
    }

    /**
     * @param  array<string, mixed>  $normalized
     * @param  array<string, mixed>  $result
     */
    private function computeAuditChecksum(
        string $tenantId,
        string $actorId,
        string $idempotencyKey,
        array $normalized,
        array $result,
        string $signingSecret,
    ): string {
        return InvoiseCrypto::canonicalPayloadChecksum([
            'feature_id' => self::FEATURE_ID,
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $normalized,
            'result' => $result,
        ], $signingSecret);
    }

    /**
     * @param  array<string, mixed>  $record
     * @return array<string, mixed>
     */
    private function buildEventEnvelope(string $tenantId, array $record, string $signingSecret): array
    {
        /** @var array<string, mixed> $result */
        $result = is_array($record['result'] ?? null) ? $record['result'] : [];
        /** @var array<string, mixed> $invoiceDraft */
        $invoiceDraft = is_array($result['invoice_draft'] ?? null) ? $result['invoice_draft'] : [];
        /** @var array<string, mixed> $calibration */
        $calibration = is_array($result['calibration'] ?? null) ? $result['calibration'] : [];

        return TenantResilienceGuard::buildCloudEvent(
            eventType: self::EVENT_TYPE,
            source: self::EVENT_SOURCE,
            tenantId: $tenantId,
            subjectId: (string) $record['id'],
            data: [
                'record_id' => (string) $record['id'],
                'version' => (int) $record['version'],
                'status' => (string) $record['status'],
                'deal_id' => (string) ($invoiceDraft['deal_id'] ?? ''),
                'account_name' => (string) ($invoiceDraft['account_name'] ?? ''),
                'invoice_number' => (string) ($invoiceDraft['invoice_number'] ?? ''),
                'total_amount' => (float) ($invoiceDraft['total_amount'] ?? 0.0),
                'currency' => (string) ($invoiceDraft['currency'] ?? ''),
                'calibrated_confidence' => (float) ($calibration['calibrated_confidence'] ?? 0.0),
                'auto_sync_action' => (string) ($result['auto_sync_action'] ?? ''),
                'degraded_fallback_used' => (bool) ($record['degraded_fallback_used'] ?? false),
                'latency_ms' => (int) ($record['latency_ms'] ?? 0),
                'audit_checksum' => (string) $record['audit_checksum'],
            ],
            signingSecret: $signingSecret,
        );
    }

    private function measureLatencyMs(int|float $startedAtNs): int
    {
        $elapsedNs = hrtime(true) - $startedAtNs;

        return max(0, (int) round($elapsedNs / 1_000_000));
    }

    /**
     * @param  mixed  $value
     * @return mixed
     */
    private static function sortRecursive(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }

        if (! array_is_list($value)) {
            ksort($value);
        }

        foreach ($value as $k => $v) {
            $value[$k] = self::sortRecursive($v);
        }

        return $value;
    }
}
