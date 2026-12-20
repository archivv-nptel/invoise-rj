<?php

declare(strict_types=1);

namespace App\Production\Batch10\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch10\Repositories\F48SpendCapWebhooksRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F48: Real-Time Spend-Cap & Anomaly Webhooks — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - SSRF-safe HTTPS webhook URL & spend-cap threshold validation
 *  - Real-time utilization %, soft/hard threshold breach & 2x baseline anomaly spike detection
 *  - Hysteresis alert-storm suppression & HMAC-SHA256 outbound payload signing
 *  - < 10000ms event-to-alert SLA verification
 *  - [SES-2] deterministic local-queue fallback when tenant control-plane degrades
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F48SpendCapWebhooksService
{
    public const EVENT_TYPE = 'com.meridian.r20.real_time_spend_cap_anomaly_webhooks.v1';
    public const SOURCE = '/api/v2/invoise_rj/spend-cap-webhooks';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/real-time-spend-cap-anomaly-webhooks';
    public const CONTRACT_VERSION = 'internal.core.v1';
    private const SLA_ALERT_MS = 10000;

    public function __construct(
        private readonly F48SpendCapWebhooksRepository $repository,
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
        $computed = $this->evaluateSpendCap($validated, $principal->tenantId, $degraded, $secret, $startedAt);
        $status = (string) $computed['status'];

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f48_' . bin2hex(random_bytes(10));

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
                'customer_id' => $validated['customer_id'],
                'utilization_pct' => $computed['utilization_pct'],
                'anomaly_spike_detected' => $computed['anomaly_spike_detected'],
                'suppressed_by_hysteresis' => $computed['suppressed_by_hysteresis'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Spend-cap webhook evaluation record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Spend-cap webhook evaluation record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->evaluateSpendCap($validated, $principal->tenantId, $degraded, $secret, $startedAt);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Spend-cap webhook evaluation record not found.', retryable: false);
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
     *   customer_id: string,
     *   currency: string,
     *   spend_cents: int,
     *   hard_cap_cents: int,
     *   baseline_daily_cents: int,
     *   soft_thresholds_pct: list<int>,
     *   hysteresis_window_seconds: int,
     *   seconds_since_last_alert: int,
     *   webhook_url: string
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $customerId = trim((string) ($payload['customer_id'] ?? ''));
        if ($customerId === '') {
            throw new ProdFeatureException(400, 'INVALID_CUSTOMER_ID', 'customer_id is required.', retryable: false);
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (! preg_match('/^[A-Z]{3}$/', $currency)) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO-4217 code.', retryable: false);
        }

        if (! isset($payload['spend_cents']) || ! is_numeric($payload['spend_cents']) || (int) $payload['spend_cents'] < 0) {
            throw new ProdFeatureException(400, 'INVALID_SPEND_CENTS', 'spend_cents must be an integer >= 0.', retryable: false);
        }
        $spendCents = (int) $payload['spend_cents'];

        if (! isset($payload['hard_cap_cents']) || ! is_numeric($payload['hard_cap_cents']) || (int) $payload['hard_cap_cents'] <= 0) {
            throw new ProdFeatureException(400, 'INVALID_HARD_CAP_CENTS', 'hard_cap_cents must be an integer > 0.', retryable: false);
        }
        $hardCapCents = (int) $payload['hard_cap_cents'];

        if (! isset($payload['baseline_daily_cents']) || ! is_numeric($payload['baseline_daily_cents']) || (int) $payload['baseline_daily_cents'] <= 0) {
            throw new ProdFeatureException(400, 'INVALID_BASELINE_DAILY_CENTS', 'baseline_daily_cents must be an integer > 0.', retryable: false);
        }
        $baselineDailyCents = (int) $payload['baseline_daily_cents'];

        $rawThresholds = $payload['soft_thresholds_pct'] ?? null;
        if (! is_array($rawThresholds) || $rawThresholds === []) {
            throw new ProdFeatureException(400, 'INVALID_SOFT_THRESHOLDS', 'soft_thresholds_pct must be a non-empty list of integers between 1 and 100.', retryable: false);
        }

        $thresholds = [];
        foreach ($rawThresholds as $threshold) {
            if (! is_numeric($threshold)) {
                throw new ProdFeatureException(400, 'INVALID_SOFT_THRESHOLDS', 'Each threshold in soft_thresholds_pct must be an integer between 1 and 100.', retryable: false);
            }
            $pct = (int) $threshold;
            if ($pct < 1 || $pct > 100) {
                throw new ProdFeatureException(400, 'INVALID_SOFT_THRESHOLDS', 'Each threshold in soft_thresholds_pct must be between 1 and 100.', retryable: false);
            }
            $thresholds[] = $pct;
        }
        $thresholds = array_values(array_unique($thresholds));
        sort($thresholds);

        $rawHysteresis = $payload['hysteresis_window_seconds'] ?? 0;
        if (! is_numeric($rawHysteresis) || (int) $rawHysteresis < 0) {
            throw new ProdFeatureException(400, 'INVALID_HYSTERESIS_WINDOW', 'hysteresis_window_seconds must be an integer >= 0.', retryable: false);
        }
        $hysteresisWindowSeconds = (int) $rawHysteresis;

        $rawSinceLast = $payload['seconds_since_last_alert'] ?? 0;
        if (! is_numeric($rawSinceLast) || (int) $rawSinceLast < 0) {
            throw new ProdFeatureException(400, 'INVALID_SECONDS_SINCE_LAST_ALERT', 'seconds_since_last_alert must be an integer >= 0.', retryable: false);
        }
        $secondsSinceLastAlert = (int) $rawSinceLast;

        $webhookUrl = trim((string) ($payload['webhook_url'] ?? ''));
        $this->assertSafeWebhookUrl($webhookUrl);

        return [
            'contract_version' => $contractVersion,
            'customer_id' => $customerId,
            'currency' => $currency,
            'spend_cents' => $spendCents,
            'hard_cap_cents' => $hardCapCents,
            'baseline_daily_cents' => $baselineDailyCents,
            'soft_thresholds_pct' => $thresholds,
            'hysteresis_window_seconds' => $hysteresisWindowSeconds,
            'seconds_since_last_alert' => $secondsSinceLastAlert,
            'webhook_url' => $webhookUrl,
        ];
    }

    private function assertSafeWebhookUrl(string $webhookUrl): void
    {
        if ($webhookUrl === '' || filter_var($webhookUrl, FILTER_VALIDATE_URL) === false) {
            throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url must be a valid external HTTPS URL.', retryable: false);
        }

        $parsed = parse_url($webhookUrl);
        if (! is_array($parsed)) {
            throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url could not be parsed.', retryable: false);
        }

        $scheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url must use https:// scheme.', retryable: false);
        }

        $rawHost = strtolower((string) ($parsed['host'] ?? ''));
        $host = trim($rawHost, '[]');
        if ($host === '') {
            throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url must include a valid host.', retryable: false);
        }

        $blockedExactHosts = ['localhost', '127.0.0.1', '0.0.0.0', '::1', '0:0:0:0:0:0:0:1'];
        if (in_array($host, $blockedExactHosts, true) || str_ends_with($host, '.localhost')) {
            throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url host is forbidden by SSRF policy.', retryable: false);
        }

        $blockedPrefixes = ['127.', '169.254.', '10.', '192.168.'];
        foreach ($blockedPrefixes as $prefix) {
            if (str_starts_with($host, $prefix)) {
                throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url IP range is forbidden by SSRF policy.', retryable: false);
            }
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            $isPublicIp = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
            if (! $isPublicIp) {
                throw new ProdFeatureException(400, 'UNSAFE_WEBHOOK_URL', 'webhook_url private or reserved IP is forbidden by SSRF policy.', retryable: false);
            }
        }
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   customer_id: string,
     *   currency: string,
     *   spend_cents: int,
     *   hard_cap_cents: int,
     *   baseline_daily_cents: int,
     *   soft_thresholds_pct: list<int>,
     *   hysteresis_window_seconds: int,
     *   seconds_since_last_alert: int,
     *   webhook_url: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function evaluateSpendCap(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
        int $startedAt,
    ): array {
        $utilizationPct = round(($validated['spend_cents'] / $validated['hard_cap_cents']) * 100, 2);

        $breachedThresholds = [];
        foreach ($validated['soft_thresholds_pct'] as $thresholdPct) {
            if ($utilizationPct >= $thresholdPct) {
                $breachedThresholds[] = $thresholdPct;
            }
        }

        $hardCapBreached = $validated['spend_cents'] >= $validated['hard_cap_cents'];
        $anomalySpikeDetected = $validated['spend_cents'] >= ($validated['baseline_daily_cents'] * 2);
        $alertTriggered = $breachedThresholds !== [] || $hardCapBreached || $anomalySpikeDetected;

        $suppressedByHysteresis = $alertTriggered
            && ($validated['seconds_since_last_alert'] < $validated['hysteresis_window_seconds']);

        if ($degraded) {
            $status = 'degraded_local_queue';
            $dispatched = false;
        } elseif ($suppressedByHysteresis) {
            $status = 'suppressed';
            $dispatched = false;
        } elseif ($alertTriggered) {
            $status = 'dispatched';
            $dispatched = true;
        } else {
            $status = 'ok';
            $dispatched = false;
        }

        $outboundPayload = [
            'tenant_id' => $tenantId,
            'customer_id' => $validated['customer_id'],
            'currency' => $validated['currency'],
            'spend_cents' => $validated['spend_cents'],
            'hard_cap_cents' => $validated['hard_cap_cents'],
            'utilization_pct' => $utilizationPct,
            'breached_thresholds_pct' => $breachedThresholds,
            'hard_cap_breached' => $hardCapBreached,
            'anomaly_spike_detected' => $anomalySpikeDetected,
            'status' => $status,
        ];
        $outboundJson = (string) json_encode($outboundPayload, JSON_UNESCAPED_SLASHES);
        $webhookSignatureHmac = hash_hmac('sha256', $outboundJson, $secret);

        $elapsedMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'customer_id' => $validated['customer_id'],
            'currency' => $validated['currency'],
            'status' => $status,
            'utilization_pct' => $utilizationPct,
            'breached_thresholds_pct' => $breachedThresholds,
            'hard_cap_breached' => $hardCapBreached,
            'anomaly_spike_detected' => $anomalySpikeDetected,
            'alert_triggered' => $alertTriggered,
            'suppressed_by_hysteresis' => $suppressedByHysteresis,
            'dispatched' => $dispatched,
            'degraded_fallback_used' => $degraded,
            'webhook_url' => $validated['webhook_url'],
            'webhook_signature_hmac' => $webhookSignatureHmac,
            'sla' => [
                'target_alert_ms' => self::SLA_ALERT_MS,
                'measured_ms' => $elapsedMs,
                'sla_met' => $elapsedMs < self::SLA_ALERT_MS,
            ],
        ];
    }
}
