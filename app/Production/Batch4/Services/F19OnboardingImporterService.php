<?php

declare(strict_types=1);

namespace App\Production\Batch4\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Repositories\F19OnboardingImporterRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F19: Zero-Friction Importer & Interactive Templates — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Progressive disclosure onboarding state machine:
 *    connect_source -> map_fields -> validate_rows -> preview_template -> completed
 *  - Deterministic field mapping & row validation (never crashes; reports invalid currency codes & negative/non-int cents)
 *  - Interactive template instantiation catalog (saas_b2b_invoice_v1, agency_retainer_v1, ecommerce_receipt_v1)
 *  - LCP < 1200ms SLA tracking (lcp_ms)
 *  - [SES-2] deterministic fallback (local_template_draft) when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F19OnboardingImporterService
{
    public const EVENT_TYPE = 'com.meridian.r20.zero_friction_importer_interactive_templates.v1';
    public const SOURCE = '/api/v2/invoise_rj/zero-friction-importer-interactive-templates';
    public const CONTRACT_VERSION = 'internal.core.v1';
    public const LCP_SLA_BUDGET_MS = 1200;

    /** @var array<int, string> */
    private const ONBOARDING_STEPS = [
        'connect_source',
        'map_fields',
        'validate_rows',
        'preview_template',
        'completed',
    ];

    /** @var array<int, string> */
    private const ALLOWED_CURRENCIES = [
        'USD',
        'EUR',
        'GBP',
        'INR',
        'CAD',
        'AUD',
        'JPY',
        'SGD',
        'CHF',
        'BRL',
        'MXN',
        'NZD',
        'SEK',
        'NOK',
        'DKK',
        'ZAR',
        'AED',
        'HKD',
    ];

    /** @var array<string, array{name: string, category: string, default_currency: string, sections: array<int, string>, interactive_blocks: array<int, string>}> */
    private const TEMPLATE_CATALOG = [
        'saas_b2b_invoice_v1' => [
            'name' => 'SaaS B2B Recurring Invoice v1',
            'category' => 'saas_b2b',
            'default_currency' => 'USD',
            'sections' => ['header_brand', 'subscription_summary', 'usage_line_items', 'tax_breakdown', 'payment_cta'],
            'interactive_blocks' => ['seat_proration_toggle', 'ach_card_switcher', 'po_number_inline_edit'],
        ],
        'agency_retainer_v1' => [
            'name' => 'Agency Monthly Retainer v1',
            'category' => 'professional_services',
            'default_currency' => 'USD',
            'sections' => ['agency_masthead', 'retainer_period', 'deliverables_ledger', 'overage_hours', 'wire_instructions'],
            'interactive_blocks' => ['milestone_approval_badge', 'retainer_rollover_calculator', 'deposit_split_selector'],
        ],
        'ecommerce_receipt_v1' => [
            'name' => 'Ecommerce Order Receipt v1',
            'category' => 'ecommerce',
            'default_currency' => 'USD',
            'sections' => ['storefront_header', 'order_items_grid', 'shipping_and_discounts', 'vat_gst_summary', 'return_policy_footer'],
            'interactive_blocks' => ['tracking_timeline_embed', 'instant_pdf_download', 'reorder_quick_action'],
        ],
    ];

    public function __construct(
        private readonly F19OnboardingImporterRepository $repository,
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

        $validated = $this->validateAndSanitize($payload, null);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->computeImporterResult($validated, $principal->tenantId, $degraded, $startedAt);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f19_' . bin2hex(random_bytes(10));
        $status = (string) $validated['current_step'];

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
                'current_step' => $validated['current_step'],
                'template_id' => $validated['template_id'],
                'valid_rows' => $computed['import_summary']['valid_rows'],
                'invalid_rows' => $computed['import_summary']['invalid_rows'],
                'lcp_ms' => $computed['sla']['lcp_ms'],
                'within_sla' => $computed['sla']['within_sla'],
                'degraded_fallback_used' => $degraded,
                'fallback_mode' => $computed['fallback_mode'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Onboarding importer record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Onboarding importer record not found.', retryable: false);
        }

        $existingPayload = is_array($existing['payload']) ? $existing['payload'] : [];
        $previousStep = (string) ($existingPayload['current_step'] ?? $existing['status']);

        $merged = array_merge($existingPayload, $payload);
        unset($merged['expected_version']);
        if (array_key_exists('step', $payload) && ! array_key_exists('current_step', $payload)) {
            $merged['current_step'] = $payload['step'];
        }

        $validated = $this->validateAndSanitize($merged, $previousStep);
        $newStatus = (string) $validated['current_step'];
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->computeImporterResult($validated, $principal->tenantId, $degraded, $startedAt);

        $secret = TenantResilienceGuard::resolveSigningSecret();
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
            status: $newStatus,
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
                'status' => $newStatus,
                'previous_step' => $previousStep,
                'current_step' => $validated['current_step'],
                'version' => $updated['version'],
                'degraded_fallback_used' => $degraded,
                'fallback_mode' => $computed['fallback_mode'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array{deleted: bool, id: string, immutable_quota_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Onboarding importer record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Validates contract, progressive disclosure step transitions, template ID, field mappings, rows, and LCP metric.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validateAndSanitize(array $payload, ?string $previousStep): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be internal.core.v1.', retryable: false);
        }

        $rawStep = $payload['current_step'] ?? ($payload['step'] ?? ($previousStep ?? 'connect_source'));
        $targetStep = is_string($rawStep) ? strtolower(trim($rawStep)) : '';
        $this->assertValidStepTransition($previousStep, $targetStep);

        $sourceType = strtolower(trim((string) ($payload['source_type'] ?? 'csv_upload')));
        if ($sourceType === '' || strlen($sourceType) > 64) {
            throw new ProdFeatureException(400, 'INVALID_SOURCE_TYPE', 'source_type must be 1..64 characters.', retryable: false);
        }

        $templateId = strtolower(trim((string) ($payload['template_id'] ?? 'saas_b2b_invoice_v1')));
        if (! array_key_exists($templateId, self::TEMPLATE_CATALOG)) {
            throw new ProdFeatureException(
                400,
                'INVALID_TEMPLATE_ID',
                'template_id must be one of: saas_b2b_invoice_v1, agency_retainer_v1, ecommerce_receipt_v1.',
                retryable: false,
            );
        }

        $rawMappings = $payload['field_mappings'] ?? [];
        if (! is_array($rawMappings)) {
            throw new ProdFeatureException(400, 'INVALID_FIELD_MAPPINGS', 'field_mappings must be an associative object.', retryable: false);
        }

        $fieldMappings = [];
        foreach ($rawMappings as $targetField => $sourceColumn) {
            $tKey = trim((string) $targetField);
            $sCol = is_scalar($sourceColumn) ? trim((string) $sourceColumn) : '';
            if ($tKey !== '' && $sCol !== '') {
                $fieldMappings[$tKey] = $sCol;
            }
        }

        $rawRows = $payload['rows'] ?? [];
        if (! is_array($rawRows)) {
            throw new ProdFeatureException(400, 'INVALID_ROWS_PAYLOAD', 'rows must be an array of row objects.', retryable: false);
        }

        $lcpMs = null;
        if (array_key_exists('lcp_ms', $payload) && $payload['lcp_ms'] !== null) {
            if (! is_numeric($payload['lcp_ms']) || (float) $payload['lcp_ms'] < 0) {
                throw new ProdFeatureException(400, 'INVALID_LCP_MS', 'lcp_ms must be a non-negative number.', retryable: false);
            }
            $lcpMs = (int) round((float) $payload['lcp_ms']);
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'current_step' => $targetStep,
            'source_type' => $sourceType,
            'template_id' => $templateId,
            'field_mappings' => $fieldMappings,
            'rows' => array_values($rawRows),
            'lcp_ms' => $lcpMs,
        ];
    }

    /**
     * Enforces strict progressive disclosure state machine:
     * connect_source -> map_fields -> validate_rows -> preview_template -> completed.
     */
    private function assertValidStepTransition(?string $previousStep, string $targetStep): void
    {
        $targetIndex = array_search($targetStep, self::ONBOARDING_STEPS, true);
        if ($targetIndex === false) {
            throw new ProdFeatureException(
                422,
                'INVALID_STEP_TRANSITION',
                sprintf('Unknown onboarding step: %s.', $targetStep === '' ? '(empty)' : $targetStep),
                retryable: false,
            );
        }

        if ($previousStep === null) {
            if ($targetStep !== 'connect_source') {
                throw new ProdFeatureException(
                    422,
                    'INVALID_STEP_TRANSITION',
                    sprintf('Onboarding must start at connect_source; cannot initialize directly at %s.', $targetStep),
                    retryable: false,
                );
            }

            return;
        }

        $previousIndex = array_search($previousStep, self::ONBOARDING_STEPS, true);
        if ($previousIndex === false) {
            throw new ProdFeatureException(
                422,
                'INVALID_STEP_TRANSITION',
                sprintf('Invalid prior onboarding step state: %s.', $previousStep),
                retryable: false,
            );
        }

        $delta = $targetIndex - $previousIndex;
        if ($delta !== 0 && $delta !== 1) {
            throw new ProdFeatureException(
                422,
                'INVALID_STEP_TRANSITION',
                sprintf('Illegal onboarding step transition from %s to %s.', $previousStep, $targetStep),
                retryable: false,
                details: [
                    'from_step' => $previousStep,
                    'to_step' => $targetStep,
                    'allowed_next_step' => self::ONBOARDING_STEPS[$previousIndex + 1] ?? null,
                ],
            );
        }
    }

    /**
     * Executes deterministic field mapping, row validation, template instantiation, and SLA evaluation.
     *
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function computeImporterResult(array $validated, string $tenantId, bool $degraded, int $startedAt): array
    {
        $currentStep = (string) $validated['current_step'];
        $stepIndex = (int) array_search($currentStep, self::ONBOARDING_STEPS, true);
        $nextStep = self::ONBOARDING_STEPS[$stepIndex + 1] ?? null;

        /** @var array<string, string> $fieldMappings */
        $fieldMappings = is_array($validated['field_mappings']) ? $validated['field_mappings'] : [];
        /** @var array<int, mixed> $rows */
        $rows = is_array($validated['rows']) ? $validated['rows'] : [];

        $importSummary = $this->mapAndValidateRows($rows, $fieldMappings);

        $templateId = (string) $validated['template_id'];
        $templateMeta = self::TEMPLATE_CATALOG[$templateId];
        $templateDigest = hash('sha256', json_encode([
            'tenant_id' => $tenantId,
            'template_id' => $templateId,
            'sections' => $templateMeta['sections'],
            'degraded' => $degraded,
        ], JSON_THROW_ON_ERROR));

        $elapsedMs = (hrtime(true) - $startedAt) / 1_000_000;
        $reportedLcp = $validated['lcp_ms'];
        $lcpMs = is_int($reportedLcp) ? $reportedLcp : max(1, (int) round($elapsedMs));

        return [
            'onboarding_state' => [
                'current_step' => $currentStep,
                'step_index' => $stepIndex,
                'total_steps' => count(self::ONBOARDING_STEPS),
                'next_step' => $nextStep,
                'completed' => $currentStep === 'completed',
                'steps' => self::ONBOARDING_STEPS,
            ],
            'import_summary' => $importSummary,
            'template_instance' => [
                'template_id' => $templateId,
                'name' => $templateMeta['name'],
                'category' => $templateMeta['category'],
                'default_currency' => $templateMeta['default_currency'],
                'sections' => $templateMeta['sections'],
                'interactive_blocks' => $degraded ? [] : $templateMeta['interactive_blocks'],
                'preview_ready' => $stepIndex >= 3,
                'template_digest' => $templateDigest,
            ],
            'sla' => [
                'lcp_budget_ms' => self::LCP_SLA_BUDGET_MS,
                'lcp_ms' => $lcpMs,
                'within_sla' => $lcpMs < self::LCP_SLA_BUDGET_MS,
                'server_elapsed_ms' => round($elapsedMs, 3),
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'local_template_draft' : 'live_importer_engine',
        ];
    }

    /**
     * Maps incoming rows via field_mappings and validates currency codes & non-negative integer-cent amounts.
     * Never throws or crashes on malformed row payloads.
     *
     * @param  array<int, mixed>  $rows
     * @param  array<string, string>  $fieldMappings
     * @return array{
     *     total_rows: int,
     *     valid_rows: int,
     *     invalid_rows: int,
     *     mapped_rows: array<int, array<string, mixed>>,
     *     error_report: array<int, array{row_index: int, errors: array<int, string>}>
     * }
     */
    private function mapAndValidateRows(array $rows, array $fieldMappings): array
    {
        $mappedRows = [];
        $errorReport = [];
        $validCount = 0;
        $invalidCount = 0;

        foreach ($rows as $index => $rawRow) {
            if (! is_array($rawRow)) {
                $invalidCount++;
                $errorReport[] = [
                    'row_index' => $index,
                    'errors' => ['MALFORMED_ROW_OBJECT: Row must be a key-value object.'],
                ];
                continue;
            }

            $mapped = $this->applyFieldMappings($rawRow, $fieldMappings);
            $rowErrors = [];

            $rawCurrency = $mapped['currency'] ?? null;
            $normalizedCurrency = null;
            if (! is_string($rawCurrency)) {
                $rowErrors[] = 'INVALID_CURRENCY_CODE: currency must be a 3-letter ISO-4217 code.';
            } else {
                $candidateCurrency = strtoupper(trim($rawCurrency));
                if (! in_array($candidateCurrency, self::ALLOWED_CURRENCIES, true)) {
                    $rowErrors[] = sprintf('INVALID_CURRENCY_CODE: Unsupported currency code "%s".', $candidateCurrency);
                } else {
                    $normalizedCurrency = $candidateCurrency;
                }
            }

            $rawAmount = $mapped['amount_cents'] ?? null;
            $normalizedAmountCents = null;
            if (is_int($rawAmount)) {
                if ($rawAmount < 0) {
                    $rowErrors[] = sprintf('NEGATIVE_AMOUNT_CENTS: amount_cents cannot be negative (%d).', $rawAmount);
                } else {
                    $normalizedAmountCents = $rawAmount;
                }
            } elseif (is_string($rawAmount) && preg_match('/^-?\d+$/', trim($rawAmount)) === 1) {
                $parsedInt = (int) trim($rawAmount);
                if ($parsedInt < 0) {
                    $rowErrors[] = sprintf('NEGATIVE_AMOUNT_CENTS: amount_cents cannot be negative (%d).', $parsedInt);
                } else {
                    $normalizedAmountCents = $parsedInt;
                }
            } else {
                $rowErrors[] = 'INVALID_AMOUNT_CENTS: amount_cents must be a non-negative integer.';
            }

            if ($rowErrors !== []) {
                $invalidCount++;
                $errorReport[] = [
                    'row_index' => $index,
                    'errors' => $rowErrors,
                ];
                continue;
            }

            $validCount++;
            $mapped['currency'] = $normalizedCurrency;
            $mapped['amount_cents'] = $normalizedAmountCents;
            $mappedRows[] = $mapped;
        }

        return [
            'total_rows' => count($rows),
            'valid_rows' => $validCount,
            'invalid_rows' => $invalidCount,
            'mapped_rows' => $mappedRows,
            'error_report' => $errorReport,
        ];
    }

    /**
     * @param  array<mixed, mixed>  $rawRow
     * @param  array<string, string>  $fieldMappings
     * @return array<string, mixed>
     */
    private function applyFieldMappings(array $rawRow, array $fieldMappings): array
    {
        $mapped = [];
        foreach ($fieldMappings as $targetField => $sourceColumn) {
            if (array_key_exists($sourceColumn, $rawRow)) {
                $mapped[$targetField] = $rawRow[$sourceColumn];
            }
        }

        foreach (['invoice_number', 'customer_name', 'currency', 'amount_cents', 'due_date'] as $canonicalField) {
            if (! array_key_exists($canonicalField, $mapped) && array_key_exists($canonicalField, $rawRow)) {
                $mapped[$canonicalField] = $rawRow[$canonicalField];
            }
        }

        return $mapped;
    }
}
