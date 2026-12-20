<?php

declare(strict_types=1);

namespace App\Production\Batch7\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch7\Repositories\F33I18nComplianceRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F33: Full i18n, RTL & Regional Compliance Pack — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Compile-time ICU message extraction, balanced brace validation, and XSS rejection
 *  - Automatic RTL/LTR direction resolution (ar, he, fa, ur => rtl)
 *  - Canonical JSON gzipped bundle budget verification (< 15,360 bytes SLA) & SHA-256 hash
 *  - [SES-2] deterministic en-US LTR baseline fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F33I18nComplianceService
{
    public const EVENT_TYPE = 'com.meridian.r20.full_i18n_rtl_regional_compliance_pack.v1';
    public const SOURCE = '/api/v2/invoise_rj/i18n-compliance';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const MAX_GZIPPED_BYTES = 15360;

    /** @var array<int, string> */
    private const ALLOWED_COMPLIANCE_PACKS = [
        'eu_vat',
        'in_gst',
        'sa_zatca',
        'us_sales_tax',
        'jp_jct',
    ];

    /** @var array<int, string> */
    private const RTL_PRIMARY_SUBTAGS = [
        'ar',
        'he',
        'fa',
        'ur',
    ];

    /** @var array<string, string> */
    private const FALLBACK_EN_US_MESSAGES = [
        'invoice.due' => 'Due: {date}',
        'invoice.title' => 'Invoice',
        'invoice.total' => 'Total: {amount}',
    ];

    public function __construct(
        private readonly F33I18nComplianceRepository $repository,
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
        $computed = $this->compileBundle($validated, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f33_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_default_locale' : 'compiled';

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
                'effective_locale' => $computed['effective_locale'],
                'direction' => $computed['direction'],
                'compliance_pack' => $validated['compliance_pack'],
                'gzipped_bytes' => $computed['gzipped_bytes'],
                'bundle_sha256' => $computed['bundle_sha256'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'i18n compliance bundle record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'i18n compliance bundle record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->compileBundle($validated, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded ? 'degraded_default_locale' : 'compiled';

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
                'effective_locale' => $computed['effective_locale'],
                'direction' => $computed['direction'],
                'bundle_sha256' => $computed['bundle_sha256'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * Soft-deletes the record without refunding immutable quota ledger and blocks resurrection.
     *
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'i18n compliance bundle record not found.', retryable: false);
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
     *   locale: string,
     *   compliance_pack: string,
     *   messages: array<string, string>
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

        $locale = trim((string) ($payload['locale'] ?? ''));
        if (preg_match('/^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-(?:[A-Z]{2}|[0-9]{3}))?$/', $locale) !== 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_LOCALE',
                'locale must be a valid BCP-47 tag (e.g., en-US, ar-SA, hi-IN).',
                retryable: false,
            );
        }

        $compliancePack = strtolower(trim((string) ($payload['compliance_pack'] ?? '')));
        if (! in_array($compliancePack, self::ALLOWED_COMPLIANCE_PACKS, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_COMPLIANCE_PACK',
                'compliance_pack must be one of: ' . implode(', ', self::ALLOWED_COMPLIANCE_PACKS) . '.',
                retryable: false,
            );
        }

        $rawMessages = $payload['messages'] ?? null;
        if (! is_array($rawMessages) || $rawMessages === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_MESSAGES',
                'messages must be a non-empty map of key => icu_template strings.',
                retryable: false,
            );
        }

        /** @var array<string, string> $messages */
        $messages = [];
        foreach ($rawMessages as $key => $template) {
            $normalizedKey = trim((string) $key);
            if ($normalizedKey === '' || preg_match('/^[a-zA-Z0-9._-]{1,128}$/', $normalizedKey) !== 1) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_MESSAGE_KEY',
                    "Invalid message key '{$normalizedKey}'.",
                    retryable: false,
                );
            }

            if (! is_string($template)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_ICU_OR_XSS',
                    "Translation value for key '{$normalizedKey}' must be a string.",
                    retryable: false,
                );
            }

            $this->assertSafeBalancedIcu($normalizedKey, $template);
            $messages[$normalizedKey] = $template;
        }

        ksort($messages);

        return [
            'contract_version' => $contractVersion,
            'locale' => $locale,
            'compliance_pack' => $compliancePack,
            'messages' => $messages,
        ];
    }

    /**
     * Rejects XSS patterns and unbalanced ICU `{`/`}` braces.
     */
    private function assertSafeBalancedIcu(string $key, string $template): void
    {
        if (
            preg_match('/<script\b/i', $template) === 1
            || preg_match('/javascript\s*:/i', $template) === 1
            || preg_match('/\bon[a-z]+\s*=/i', $template) === 1
        ) {
            throw new ProdFeatureException(
                400,
                'INVALID_ICU_OR_XSS',
                "XSS vector rejected in translation key '{$key}'.",
                retryable: false,
            );
        }

        $depth = 0;
        $length = strlen($template);
        for ($i = 0; $i < $length; $i++) {
            $ch = $template[$i];
            if ($ch === '{') {
                $depth++;
            } elseif ($ch === '}') {
                $depth--;
                if ($depth < 0) {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_ICU_OR_XSS',
                        "Unbalanced closing ICU brace in translation key '{$key}'.",
                        retryable: false,
                    );
                }
            }
        }

        if ($depth !== 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_ICU_OR_XSS',
                "Unclosed ICU brace in translation key '{$key}'.",
                retryable: false,
            );
        }
    }

    /**
     * Extracts ICU placeholder names referenced inside a balanced template.
     *
     * @return array<int, string>
     */
    private function extractPlaceholders(string $template): array
    {
        /** @var array<int, string> $placeholders */
        $placeholders = [];
        $depth = 0;
        $length = strlen($template);
        for ($i = 0; $i < $length; $i++) {
            $ch = $template[$i];
            if ($ch === '{') {
                if ($depth === 0) {
                    $rest = substr($template, $i + 1);
                    if (preg_match('/^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*[,}]/', $rest, $matches) === 1) {
                        $name = $matches[1];
                        if (! in_array($name, $placeholders, true)) {
                            $placeholders[] = $name;
                        }
                    }
                }
                $depth++;
            } elseif ($ch === '}') {
                $depth--;
            }
        }

        return $placeholders;
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   locale: string,
     *   compliance_pack: string,
     *   messages: array<string, string>
     * }  $validated
     * @return array<string, mixed>
     */
    private function compileBundle(array $validated, bool $degraded): array
    {
        $effectiveLocale = $degraded ? 'en-US' : $validated['locale'];
        $effectiveMessages = $degraded ? self::FALLBACK_EN_US_MESSAGES : $validated['messages'];
        ksort($effectiveMessages);

        $dashPos = strpos($effectiveLocale, '-');
        $primarySubtag = strtolower($dashPos !== false ? substr($effectiveLocale, 0, $dashPos) : $effectiveLocale);
        $direction = in_array($primarySubtag, self::RTL_PRIMARY_SUBTAGS, true) ? 'rtl' : 'ltr';

        /** @var array<string, array<int, string>> $placeholdersByKey */
        $placeholdersByKey = [];
        $placeholderCount = 0;
        foreach ($effectiveMessages as $key => $template) {
            $extracted = $this->extractPlaceholders($template);
            $placeholdersByKey[$key] = $extracted;
            $placeholderCount += count($extracted);
        }

        $canonicalBundle = [
            'compliance_pack' => $validated['compliance_pack'],
            'direction' => $direction,
            'locale' => $effectiveLocale,
            'messages' => $effectiveMessages,
        ];
        $canonicalJson = json_encode($canonicalBundle, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $gzipped = gzencode($canonicalJson, 9);
        if ($gzipped === false) {
            throw new ProdFeatureException(
                500,
                'GZIP_COMPRESSION_FAILED',
                'Failed to gzip canonical i18n bundle.',
                retryable: true,
            );
        }

        $gzippedBytes = strlen($gzipped);
        if ($gzippedBytes >= self::MAX_GZIPPED_BYTES) {
            throw new ProdFeatureException(
                400,
                'BUNDLE_BUDGET_EXCEEDED',
                sprintf(
                    'Gzipped locale bundle (%d bytes) exceeds maximum SLA budget (< %d bytes).',
                    $gzippedBytes,
                    self::MAX_GZIPPED_BYTES,
                ),
                retryable: false,
            );
        }

        $bundleSha256 = hash('sha256', $canonicalJson);

        return [
            'contract_version' => $validated['contract_version'],
            'requested_locale' => $validated['locale'],
            'effective_locale' => $effectiveLocale,
            'direction' => $direction,
            'compliance_pack' => $validated['compliance_pack'],
            'message_count' => count($effectiveMessages),
            'placeholder_count' => $placeholderCount,
            'placeholders_by_key' => $placeholdersByKey,
            'uncompressed_bytes' => strlen($canonicalJson),
            'gzipped_bytes' => $gzippedBytes,
            'budget_bytes' => self::MAX_GZIPPED_BYTES,
            'sla_met' => true,
            'bundle_sha256' => $bundleSha256,
            'degraded_fallback_used' => $degraded,
            'messages' => $effectiveMessages,
        ];
    }
}
