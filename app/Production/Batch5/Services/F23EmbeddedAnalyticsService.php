<?php

declare(strict_types=1);

namespace App\Production\Batch5\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Repositories\F23EmbeddedAnalyticsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F23 (R37): Embedded Analytics & Executive Dashboards — Production Execution Kernel.
 *
 * Contract: contracts.bi.embed.jwt.v1 (OWN-15)
 * Implements:
 *  - Short-lived HS256 JWS embed token minting (60..900s TTL; > 900s rejected with 422 TTL_EXCEEDS_LIMIT)
 *  - Constant-time JWS verification with expiration and tenant RLS binding checks
 *  - Mandatory server-side tenant_id RLS pinning (blocks caller tenant spoofing in rls_filters)
 *  - 5-field cron schedule validation and export format validation (pdf|csv|png|embed)
 *  - Server-measured render/mint latency against < 250ms P95 widget SLA
 *  - [SES-2] deterministic cached executive KPI snapshot fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F23EmbeddedAnalyticsService
{
    public const EVENT_TYPE = 'com.meridian.r20.r37_embedded_analytics_executive_dashboards.v1';
    public const SOURCE = '/api/v2/invoise_rj/r37-embedded-analytics-executive-dashboards';
    public const CONTRACT_VERSION = 'contracts.bi.embed.jwt.v1';
    public const MIN_TTL_SECONDS = 60;
    public const MAX_TTL_SECONDS = 900;
    public const WIDGET_SLA_P95_MS = 250;

    /** @var array<int, string> */
    private const ALLOWED_FORMATS = ['pdf', 'csv', 'png', 'embed'];

    /** @var array<int, string> */
    private const ALLOWED_UPDATE_STATUSES = ['active', 'paused', 'revoked'];

    public function __construct(
        private readonly F23EmbeddedAnalyticsRepository $repository,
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

        $parsed = $this->validateAndPinPayload($payload, $principal->tenantId);
        $validated = $parsed['validated'];
        $spoofedRlsOverridden = $parsed['spoofed_rls_tenant_overridden'];

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->mintEmbedResult(
            validated: $validated,
            principal: $principal,
            degraded: $degraded,
            spoofedRlsOverridden: $spoofedRlsOverridden,
            secret: $secret,
        );

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f23_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_snapshot' : 'active',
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
                'contract_version' => self::CONTRACT_VERSION,
                'dashboard_id' => $validated['dashboard_id'],
                'format' => $validated['format'],
                'ttl_seconds' => $validated['ttl_seconds'],
                'degraded_fallback_used' => $degraded,
                'meets_widget_sla' => $computed['sla']['meets_sla'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Embedded analytics schedule or token record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Embedded analytics schedule or token record not found.', retryable: false);
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = is_array($existing['payload']) ? $existing['payload'] : [];
        $merged = array_merge($existingPayload, $payload);

        $parsed = $this->validateAndPinPayload($merged, $principal->tenantId);
        $validated = $parsed['validated'];
        $spoofedRlsOverridden = $parsed['spoofed_rls_tenant_overridden'];

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->mintEmbedResult(
            validated: $validated,
            principal: $principal,
            degraded: $degraded,
            spoofedRlsOverridden: $spoofedRlsOverridden,
            secret: $secret,
        );

        $newStatus = $degraded ? 'degraded_snapshot' : 'active';
        if (isset($payload['status']) && is_string($payload['status'])) {
            $requestedStatus = strtolower(trim($payload['status']));
            if (in_array($requestedStatus, self::ALLOWED_UPDATE_STATUSES, true)) {
                $newStatus = $requestedStatus;
            }
        }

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
                'version' => $updated['version'],
                'dashboard_id' => $validated['dashboard_id'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Embedded analytics schedule or token record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Verifies a minted HS256 embed JWS token using constant-time HMAC comparison,
     * expiration enforcement, and strict tenant RLS binding.
     */
    public function verifyEmbedToken(string $token, string $expectedTenantId, ?int $now = null): bool
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return false;
        }

        [$headerB64, $payloadB64, $signatureB64] = $parts;
        if ($headerB64 === '' || $payloadB64 === '' || $signatureB64 === '') {
            return false;
        }

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $expectedSignature = self::base64UrlEncode(
            hash_hmac('sha256', $headerB64 . '.' . $payloadB64, $secret, true)
        );

        if (! hash_equals($expectedSignature, $signatureB64)) {
            return false;
        }

        $headerJson = self::base64UrlDecode($headerB64);
        $payloadJson = self::base64UrlDecode($payloadB64);
        if ($headerJson === null || $payloadJson === null) {
            return false;
        }

        $header = json_decode($headerJson, true);
        $claims = json_decode($payloadJson, true);
        if (! is_array($header) || ! is_array($claims)) {
            return false;
        }

        if (($header['alg'] ?? null) !== 'HS256' || ($header['typ'] ?? null) !== 'JWT') {
            return false;
        }

        if (($claims['aud'] ?? null) !== self::CONTRACT_VERSION) {
            return false;
        }

        if (! isset($claims['exp']) || ! is_int($claims['exp'])) {
            return false;
        }

        $currentTime = $now ?? time();
        if ($claims['exp'] <= $currentTime) {
            return false;
        }

        if (($claims['tenant_id'] ?? null) !== $expectedTenantId) {
            return false;
        }

        if (! isset($claims['rls']) || ! is_array($claims['rls'])) {
            return false;
        }

        return ($claims['rls']['tenant_id'] ?? null) === $expectedTenantId;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *     validated: array{
     *         contract_version: string,
     *         dashboard_id: string,
     *         ttl_seconds: int,
     *         cron_schedule: ?string,
     *         format: string,
     *         rls_filters: array<string, string|int|float|bool>
     *     },
     *     spoofed_rls_tenant_overridden: bool
     * }
     */
    private function validateAndPinPayload(array $payload, string $authenticatedTenantId): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'INVALID_CONTRACT_VERSION',
                'contract_version must be contracts.bi.embed.jwt.v1.',
                retryable: false,
            );
        }

        $dashboardId = trim((string) ($payload['dashboard_id'] ?? ''));
        if ($dashboardId === '' || strlen($dashboardId) > 128) {
            throw new ProdFeatureException(
                400,
                'INVALID_DASHBOARD_ID',
                'dashboard_id must be between 1 and 128 characters.',
                retryable: false,
            );
        }

        $rawTtl = $payload['ttl_seconds'] ?? 300;
        if (! is_numeric($rawTtl)) {
            throw new ProdFeatureException(
                422,
                'INVALID_TTL_SECONDS',
                'ttl_seconds must be an integer between 60 and 900.',
                retryable: false,
            );
        }

        $ttlSeconds = (int) $rawTtl;
        if ($ttlSeconds > self::MAX_TTL_SECONDS) {
            throw new ProdFeatureException(
                422,
                'TTL_EXCEEDS_LIMIT',
                'ttl_seconds must not exceed 900 seconds for short-lived embed tokens.',
                retryable: false,
            );
        }
        if ($ttlSeconds < self::MIN_TTL_SECONDS) {
            throw new ProdFeatureException(
                422,
                'INVALID_TTL_SECONDS',
                'ttl_seconds must be at least 60 seconds.',
                retryable: false,
            );
        }

        $cronSchedule = null;
        if (isset($payload['cron_schedule']) && $payload['cron_schedule'] !== '') {
            if (! is_string($payload['cron_schedule'])) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_CRON_SCHEDULE',
                    'cron_schedule must be a valid 5-field cron expression string.',
                    retryable: false,
                );
            }
            $trimmedCron = trim($payload['cron_schedule']);
            if (! $this->isValidCronExpression($trimmedCron)) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_CRON_SCHEDULE',
                    'cron_schedule must be a valid 5-field cron expression (minute hour dom month dow).',
                    retryable: false,
                );
            }
            $cronSchedule = $trimmedCron;
        }

        $format = strtolower(trim((string) ($payload['format'] ?? 'embed')));
        if (! in_array($format, self::ALLOWED_FORMATS, true)) {
            throw new ProdFeatureException(
                422,
                'INVALID_EXPORT_FORMAT',
                'format must be one of: pdf, csv, png, embed.',
                retryable: false,
            );
        }

        $rawRls = $payload['rls_filters'] ?? [];
        if (! is_array($rawRls)) {
            throw new ProdFeatureException(
                400,
                'INVALID_RLS_FILTERS',
                'rls_filters must be an associative object of scalar filter values.',
                retryable: false,
            );
        }

        /** @var array<string, string|int|float|bool> $pinnedRls */
        $pinnedRls = [];
        $spoofedAttempted = false;

        foreach ($rawRls as $key => $value) {
            $filterKey = trim((string) $key);
            if ($filterKey === '' || strlen($filterKey) > 64 || ! preg_match('/^[a-zA-Z0-9_.-]+$/', $filterKey)) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_RLS_FILTER_KEY',
                    'rls_filters keys must be 1..64 alphanumeric/underscore/dot/hyphen characters.',
                    retryable: false,
                );
            }

            if (! is_string($value) && ! is_int($value) && ! is_float($value) && ! is_bool($value)) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_RLS_FILTER_VALUE',
                    "rls_filters value for '{$filterKey}' must be a scalar.",
                    retryable: false,
                );
            }

            if ($filterKey === 'tenant_id') {
                if ((string) $value !== $authenticatedTenantId) {
                    $spoofedAttempted = true;
                }
                continue;
            }

            $pinnedRls[$filterKey] = $value;
        }

        // Forcefully pin tenant_id from authenticated principal so caller can never spoof tenant RLS.
        $pinnedRls['tenant_id'] = $authenticatedTenantId;
        ksort($pinnedRls);

        return [
            'validated' => [
                'contract_version' => self::CONTRACT_VERSION,
                'dashboard_id' => $dashboardId,
                'ttl_seconds' => $ttlSeconds,
                'cron_schedule' => $cronSchedule,
                'format' => $format,
                'rls_filters' => $pinnedRls,
            ],
            'spoofed_rls_tenant_overridden' => $spoofedAttempted,
        ];
    }

    /**
     * @param  array{
     *     contract_version: string,
     *     dashboard_id: string,
     *     ttl_seconds: int,
     *     cron_schedule: ?string,
     *     format: string,
     *     rls_filters: array<string, string|int|float|bool>
     * }  $validated
     * @return array{
     *     contract_version: string,
     *     dashboard_id: string,
     *     format: string,
     *     cron_schedule: ?string,
     *     embed_token: string,
     *     token_type: string,
     *     algorithm: string,
     *     issued_at: int,
     *     expires_at: int,
     *     ttl_seconds: int,
     *     rls_filters: array<string, string|int|float|bool>,
     *     tenant_rls_pinned: bool,
     *     spoofed_rls_tenant_overridden: bool,
     *     sla: array{measured_latency_ms: float, p95_target_ms: int, meets_sla: bool},
     *     degraded_fallback_used: bool,
     *     fallback_mode: string,
     *     cached_snapshot: ?array{snapshot_id: string, dashboard_id: string, tenant_id: string, mode: string, stale_safe: bool}
     * }
     */
    private function mintEmbedResult(
        array $validated,
        AuthenticatedPrincipal $principal,
        bool $degraded,
        bool $spoofedRlsOverridden,
        string $secret,
    ): array {
        $mintStartedAt = hrtime(true);
        $issuedAt = time();
        $expiresAt = $issuedAt + $validated['ttl_seconds'];

        $header = [
            'alg' => 'HS256',
            'typ' => 'JWT',
            'kid' => 'invoise-rj-bi-embed-v1',
        ];

        $claims = [
            'iss' => 'invoise_rj.embedded_analytics',
            'aud' => self::CONTRACT_VERSION,
            'sub' => $principal->actorId,
            'tenant_id' => $principal->tenantId,
            'dashboard_id' => $validated['dashboard_id'],
            'format' => $validated['format'],
            'rls' => $validated['rls_filters'],
            'iat' => $issuedAt,
            'exp' => $expiresAt,
            'jti' => 'jti_' . bin2hex(random_bytes(8)),
            'degraded' => $degraded,
        ];

        $headerB64 = self::base64UrlEncode(json_encode($header, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $payloadB64 = self::base64UrlEncode(json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
        $signingInput = $headerB64 . '.' . $payloadB64;
        $signatureB64 = self::base64UrlEncode(hash_hmac('sha256', $signingInput, $secret, true));
        $embedToken = $signingInput . '.' . $signatureB64;

        $mintElapsedMs = round((hrtime(true) - $mintStartedAt) / 1_000_000, 3);

        $cachedSnapshot = $degraded
            ? [
                'snapshot_id' => 'snap_' . substr(InvoiseCrypto::sha256Hex($principal->tenantId . ':' . $validated['dashboard_id']), 0, 16),
                'dashboard_id' => $validated['dashboard_id'],
                'tenant_id' => $principal->tenantId,
                'mode' => 'cached_executive_kpi_snapshot',
                'stale_safe' => true,
            ]
            : null;

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'dashboard_id' => $validated['dashboard_id'],
            'format' => $validated['format'],
            'cron_schedule' => $validated['cron_schedule'],
            'embed_token' => $embedToken,
            'token_type' => 'Bearer',
            'algorithm' => 'HS256',
            'issued_at' => $issuedAt,
            'expires_at' => $expiresAt,
            'ttl_seconds' => $validated['ttl_seconds'],
            'rls_filters' => $validated['rls_filters'],
            'tenant_rls_pinned' => true,
            'spoofed_rls_tenant_overridden' => $spoofedRlsOverridden,
            'sla' => [
                'measured_latency_ms' => $mintElapsedMs,
                'p95_target_ms' => self::WIDGET_SLA_P95_MS,
                'meets_sla' => $mintElapsedMs < (float) self::WIDGET_SLA_P95_MS,
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'cached_executive_kpi_snapshot' : 'live_embedded_bi_query',
            'cached_snapshot' => $cachedSnapshot,
        ];
    }

    private function isValidCronExpression(string $expression): bool
    {
        $fields = preg_split('/\s+/', trim($expression));
        if ($fields === false || count($fields) !== 5) {
            return false;
        }

        $ranges = [
            [0, 59],
            [0, 23],
            [1, 31],
            [1, 12],
            [0, 7],
        ];

        foreach ($fields as $index => $field) {
            [$min, $max] = $ranges[$index];
            if (! $this->isValidCronField($field, $min, $max)) {
                return false;
            }
        }

        return true;
    }

    private function isValidCronField(string $field, int $min, int $max): bool
    {
        if ($field === '') {
            return false;
        }

        $segments = explode(',', $field);
        foreach ($segments as $segment) {
            if (preg_match('/^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/', $segment, $matches) !== 1) {
                return false;
            }

            if (isset($matches[2])) {
                $step = (int) $matches[2];
                if ($step < 1) {
                    return false;
                }
            }

            $rangePart = $matches[1];
            if ($rangePart === '*') {
                continue;
            }

            if (str_contains($rangePart, '-')) {
                [$startRaw, $endRaw] = explode('-', $rangePart, 2);
                $start = (int) $startRaw;
                $end = (int) $endRaw;
                if ($start < $min || $end > $max || $start > $end) {
                    return false;
                }
            } else {
                $val = (int) $rangePart;
                if ($val < $min || $val > $max) {
                    return false;
                }
            }
        }

        return true;
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): ?string
    {
        $remainder = strlen($data) % 4;
        if ($remainder !== 0) {
            $data .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
