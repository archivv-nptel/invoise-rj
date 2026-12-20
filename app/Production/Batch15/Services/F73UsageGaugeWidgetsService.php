<?php

declare(strict_types=1);

namespace App\Production\Batch15\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch15\Repositories\F73UsageGaugeWidgetsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F73: Embedded White-Label Usage-Gauge Widgets — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Widget spec & 45KB bundle budget validation with TTL bounds (60..3600s)
 *  - Tenant-scoped HS256 JWT issuance (iss, tid, sub, metric, exp) & Shadow DOM isolation config
 *  - Basis-point usage calculation (usage_pct_bps = intdiv(used_units * 10000, quota_units))
 *  - [SES-2] deterministic fallback when tenant degrades: static gauge snapshot with scoped_jwt = null
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F73UsageGaugeWidgetsService
{
    public const EVENT_TYPE = 'com.meridian.r20.embedded_white_label_usage_gauge_widgets.v1';
    public const SOURCE = '/api/v2/invoise_rj/usage-gauge-widgets';
    public const CONTRACT_VERSION = 'internal.core.v1';

    private const MAX_BUNDLE_SIZE_KB = 45;
    private const MIN_TTL_SECONDS = 60;
    private const MAX_TTL_SECONDS = 3600;
    private const DEFAULT_THEME_ACCENT_HEX = '#2563EB';

    public function __construct(
        private readonly F73UsageGaugeWidgetsRepository $repository,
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
        $computed = $this->computeWidgetConfig($validated, $principal->tenantId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f73_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['widget_status'],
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
                'widget_id' => $validated['widget_id'],
                'customer_id' => $validated['customer_id'],
                'metric_key' => $validated['metric_key'],
                'usage_pct_bps' => $computed['usage_pct_bps'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage-gauge widget record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage-gauge widget record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->computeWidgetConfig($validated, $principal->tenantId, $degraded, $secret);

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
            status: (string) $computed['widget_status'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage-gauge widget record not found.', retryable: false);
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
     *   widget_id: string,
     *   customer_id: string,
     *   metric_key: string,
     *   used_units: int,
     *   quota_units: int,
     *   ttl_seconds: int,
     *   bundle_size_kb: int,
     *   theme_accent_hex: string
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

        $widgetId = trim((string) ($payload['widget_id'] ?? ''));
        $customerId = trim((string) ($payload['customer_id'] ?? ''));
        $metricKey = trim((string) ($payload['metric_key'] ?? ''));

        if ($widgetId === '' || $customerId === '' || $metricKey === '') {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_INPUT',
                'widget_id, customer_id, and metric_key are required non-empty strings.',
                retryable: false,
            );
        }

        if (! isset($payload['used_units']) || ! is_numeric($payload['used_units']) || (int) $payload['used_units'] < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_INPUT',
                'used_units must be an integer >= 0.',
                retryable: false,
            );
        }
        $usedUnits = (int) $payload['used_units'];

        if (! isset($payload['quota_units']) || ! is_numeric($payload['quota_units']) || (int) $payload['quota_units'] <= 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_INPUT',
                'quota_units must be an integer > 0.',
                retryable: false,
            );
        }
        $quotaUnits = (int) $payload['quota_units'];

        if (! isset($payload['ttl_seconds']) || ! is_numeric($payload['ttl_seconds'])) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_TTL',
                'ttl_seconds must be an integer between 60 and 3600.',
                retryable: false,
            );
        }
        $ttlSeconds = (int) $payload['ttl_seconds'];
        if ($ttlSeconds < self::MIN_TTL_SECONDS || $ttlSeconds > self::MAX_TTL_SECONDS) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_TTL',
                'ttl_seconds must be between 60 and 3600 seconds.',
                retryable: false,
            );
        }

        if (! isset($payload['bundle_size_kb']) || ! is_numeric($payload['bundle_size_kb'])) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_INPUT',
                'bundle_size_kb must be an integer between 1 and 100.',
                retryable: false,
            );
        }
        $bundleSizeKb = (int) $payload['bundle_size_kb'];
        if ($bundleSizeKb < 1 || $bundleSizeKb > 100) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_INPUT',
                'bundle_size_kb must be between 1 and 100.',
                retryable: false,
            );
        }
        if ($bundleSizeKb > self::MAX_BUNDLE_SIZE_KB) {
            throw new ProdFeatureException(
                400,
                'WIDGET_BUNDLE_SIZE_EXCEEDED',
                'Widget bundle_size_kb exceeds the 45KB production budget.',
                retryable: false,
            );
        }

        $rawThemeHex = isset($payload['theme_accent_hex'])
            ? trim((string) $payload['theme_accent_hex'])
            : self::DEFAULT_THEME_ACCENT_HEX;
        if ($rawThemeHex === '') {
            $rawThemeHex = self::DEFAULT_THEME_ACCENT_HEX;
        }
        if (! preg_match('/^#[0-9A-Fa-f]{6}$/', $rawThemeHex)) {
            throw new ProdFeatureException(
                400,
                'INVALID_WIDGET_INPUT',
                'theme_accent_hex must be a valid #RRGGBB hex color.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'widget_id' => $widgetId,
            'customer_id' => $customerId,
            'metric_key' => $metricKey,
            'used_units' => $usedUnits,
            'quota_units' => $quotaUnits,
            'ttl_seconds' => $ttlSeconds,
            'bundle_size_kb' => $bundleSizeKb,
            'theme_accent_hex' => strtoupper($rawThemeHex),
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   widget_id: string,
     *   customer_id: string,
     *   metric_key: string,
     *   used_units: int,
     *   quota_units: int,
     *   ttl_seconds: int,
     *   bundle_size_kb: int,
     *   theme_accent_hex: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function computeWidgetConfig(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
    ): array {
        $usagePctBps = intdiv($validated['used_units'] * 10000, $validated['quota_units']);

        if ($degraded) {
            $scopedJwt = null;
            $status = 'degraded_static_gauge_only';
            $expiresAt = null;
        } else {
            $issuedAt = time();
            $expiresAt = $issuedAt + $validated['ttl_seconds'];
            $scopedJwt = $this->issueScopedHs256Jwt([
                'iss' => 'invoise-rj',
                'tid' => $tenantId,
                'sub' => $validated['customer_id'],
                'metric' => $validated['metric_key'],
                'exp' => $expiresAt,
                'iat' => $issuedAt,
                'wid' => $validated['widget_id'],
            ], $secret);
            $status = 'widget_token_issued';
        }

        return [
            'contract_version' => $validated['contract_version'],
            'widget_status' => $status,
            'widget_id' => $validated['widget_id'],
            'customer_id' => $validated['customer_id'],
            'metric_key' => $validated['metric_key'],
            'used_units' => $validated['used_units'],
            'quota_units' => $validated['quota_units'],
            'usage_pct_bps' => $usagePctBps,
            'ttl_seconds' => $validated['ttl_seconds'],
            'expires_at' => $expiresAt,
            'scoped_jwt' => $scopedJwt,
            'bundle_size_kb' => $validated['bundle_size_kb'],
            'bundle_within_45kb_budget' => true,
            'shadow_dom_isolation' => true,
            'theme_accent_hex' => $validated['theme_accent_hex'],
            'widget_config_sha256' => hash(
                'sha256',
                $tenantId
                . '|' . $validated['widget_id']
                . '|' . $validated['customer_id']
                . '|' . $validated['metric_key']
                . '|' . $usagePctBps
                . '|' . ($degraded ? '1' : '0'),
            ),
        ];
    }

    /**
     * @param  array<string, int|string>  $claims
     */
    private function issueScopedHs256Jwt(array $claims, string $secret): string
    {
        $headerEncoded = $this->base64UrlEncode(json_encode([
            'alg' => 'HS256',
            'typ' => 'JWT',
        ], JSON_THROW_ON_ERROR));

        $payloadEncoded = $this->base64UrlEncode(json_encode($claims, JSON_THROW_ON_ERROR));
        $signingInput = $headerEncoded . '.' . $payloadEncoded;
        $signatureEncoded = $this->base64UrlEncode(hash_hmac('sha256', $signingInput, $secret, true));

        return $signingInput . '.' . $signatureEncoded;
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
