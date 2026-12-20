<?php

declare(strict_types=1);

namespace App\Production\Batch4\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Repositories\F20UsageBillingRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F20: Stripe/Usage Metering & Self-Serve Billing — Production Execution Kernel.
 *
 * Contract: contracts.telemetry.otel.v1 (OWN-14)
 * Implements:
 *  - Windowed usage aggregation (`billing_window` YYYY-MM, `plan_tier` in free|pro|enterprise)
 *  - Deterministic `event_id` deduplication within each billing window
 *  - Exact integer-cent overage billing calculation (`included_api_calls`, `overage_unit_price_cents`, `overage_units`, `overage_amount_cents`)
 *  - Optional Stripe-style webhook signature verification (`hash_hmac('sha256', ...)` + `hash_equals(...)` -> 403 INVALID_WEBHOOK_SIGNATURE)
 *  - Cached entitlement check summary tracked against < 10ms SLA
 *  - [SES-2] deterministic fallback when tenant is degraded (`degraded_fallback_used = true`, `fallback_mode = 'local_entitlement_snapshot'`)
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger (no refund / no resurrection)
 */
final class F20UsageBillingService
{
    public const EVENT_TYPE = 'com.meridian.r20.stripe_usage_metering_self_serve_billing.v1';
    public const SOURCE = '/api/v2/invoise_rj/stripe-usage-metering-self-serve-billing';
    public const CONTRACT_VERSION = 'contracts.telemetry.otel.v1';

    private const ENTITLEMENT_SLA_MS = 10;

    /**
     * @var array<string, array{included_api_calls: int, overage_unit_price_cents: int, base_price_cents: int, overage_allowed: bool}>
     */
    private const PLAN_TIERS = [
        'free' => [
            'included_api_calls' => 1000,
            'overage_unit_price_cents' => 5,
            'base_price_cents' => 0,
            'overage_allowed' => false,
        ],
        'pro' => [
            'included_api_calls' => 50000,
            'overage_unit_price_cents' => 2,
            'base_price_cents' => 4900,
            'overage_allowed' => true,
        ],
        'enterprise' => [
            'included_api_calls' => 500000,
            'overage_unit_price_cents' => 1,
            'base_price_cents' => 29900,
            'overage_allowed' => true,
        ],
    ];

    /** @var array<int, string> */
    private const ALLOWED_UPDATE_STATUSES = ['active', 'paused', 'canceled'];

    public function __construct(
        private readonly F20UsageBillingRepository $repository,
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

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $parsed = $this->validateAndSanitize($payload, $secret);
        $validated = $parsed['payload'];
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);

        $computed = $this->computeUsageAndEntitlements(
            $validated,
            $parsed['webhook_verification'],
            $parsed['dedup_stats'],
            $principal->tenantId,
            $degraded,
            $startedAt,
        );

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f20_' . bin2hex(random_bytes(10));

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

        $billing = $computed['billing'];
        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'contract_version' => self::CONTRACT_VERSION,
                'status' => $record['status'],
                'billing_window' => $validated['billing_window'],
                'plan_tier' => $validated['plan_tier'],
                'overage_units' => $billing['overage_units'],
                'overage_amount_cents' => $billing['overage_amount_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage billing entitlement record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage billing entitlement record not found.', retryable: false);
        }

        $requestedStatus = null;
        if (isset($payload['status'])) {
            $candidateStatus = strtolower(trim((string) $payload['status']));
            if (! in_array($candidateStatus, self::ALLOWED_UPDATE_STATUSES, true)) {
                throw new ProdFeatureException(400, 'INVALID_STATUS', 'status must be one of: active, paused, canceled.', retryable: false);
            }
            $requestedStatus = $candidateStatus;
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $merged = array_merge($existingPayload, $payload);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $parsed = $this->validateAndSanitize($merged, $secret);
        $validated = $parsed['payload'];
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $newStatus = $requestedStatus ?? ($degraded ? 'degraded_snapshot' : 'active');

        $computed = $this->computeUsageAndEntitlements(
            $validated,
            $parsed['webhook_verification'],
            $parsed['dedup_stats'],
            $principal->tenantId,
            $degraded,
            $startedAt,
        );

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

        $billing = $computed['billing'];
        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'contract_version' => self::CONTRACT_VERSION,
                'status' => $newStatus,
                'version' => $updated['version'],
                'plan_tier' => $validated['plan_tier'],
                'overage_units' => $billing['overage_units'],
                'overage_amount_cents' => $billing['overage_amount_cents'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Usage billing entitlement record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Validates billing window, plan tier, meter events (with event_id deduplication),
     * optional pricing overrides, and optional Stripe-style webhook signature.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *     payload: array<string, mixed>,
     *     webhook_verification: array<string, mixed>,
     *     dedup_stats: array{raw_event_count: int, deduplicated_event_count: int, duplicate_events_dropped: int}
     * }
     */
    private function validateAndSanitize(array $payload, string $signingSecret): array
    {
        $contract = isset($payload['contract_version']) ? trim((string) $payload['contract_version']) : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be contracts.telemetry.otel.v1.', retryable: false);
        }

        $billingWindow = trim((string) ($payload['billing_window'] ?? ''));
        if (preg_match('/^\d{4}-(0[1-9]|1[0-2])$/', $billingWindow) !== 1) {
            throw new ProdFeatureException(400, 'INVALID_BILLING_WINDOW', 'billing_window must follow YYYY-MM format.', retryable: false);
        }

        $planTier = strtolower(trim((string) ($payload['plan_tier'] ?? '')));
        if (! array_key_exists($planTier, self::PLAN_TIERS)) {
            throw new ProdFeatureException(400, 'INVALID_PLAN_TIER', 'plan_tier must be one of: free, pro, enterprise.', retryable: false);
        }

        $currency = strtolower(trim((string) ($payload['currency'] ?? 'usd')));
        if (preg_match('/^[a-z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(400, 'INVALID_CURRENCY', 'currency must be a 3-letter ISO code.', retryable: false);
        }

        $rawEvents = $payload['meter_events'] ?? [];
        if (! is_array($rawEvents)) {
            throw new ProdFeatureException(400, 'INVALID_METER_EVENTS', 'meter_events must be an array.', retryable: false);
        }

        $seenEventIds = [];
        $deduplicatedEvents = [];
        $rawEventCount = 0;

        foreach ($rawEvents as $rawEvent) {
            if (! is_array($rawEvent)) {
                throw new ProdFeatureException(400, 'INVALID_METER_EVENT', 'Each meter_event must be an associative object.', retryable: false);
            }
            $rawEventCount++;

            $eventId = trim((string) ($rawEvent['event_id'] ?? ''));
            if ($eventId === '' || strlen($eventId) > 128) {
                throw new ProdFeatureException(400, 'INVALID_METER_EVENT_ID', 'Each meter_event requires event_id (1..128 chars).', retryable: false);
            }

            $metric = trim((string) ($rawEvent['metric'] ?? ''));
            if ($metric === '' || strlen($metric) > 64) {
                throw new ProdFeatureException(400, 'INVALID_METER_METRIC', 'Each meter_event requires metric (1..64 chars).', retryable: false);
            }

            $rawQty = $rawEvent['quantity'] ?? null;
            if (! is_int($rawQty) && ! (is_string($rawQty) && preg_match('/^-?\d+$/', $rawQty) === 1)) {
                throw new ProdFeatureException(422, 'INVALID_METER_QUANTITY', 'Each meter_event quantity must be an integer >= 0.', retryable: false);
            }

            $quantity = (int) $rawQty;
            if ($quantity < 0) {
                throw new ProdFeatureException(422, 'INVALID_METER_QUANTITY', 'Each meter_event quantity must be >= 0.', retryable: false);
            }

            if (isset($seenEventIds[$eventId])) {
                continue;
            }

            $seenEventIds[$eventId] = true;
            $deduplicatedEvents[] = [
                'event_id' => $eventId,
                'metric' => $metric,
                'quantity' => $quantity,
            ];
        }

        $webhookVerification = $this->verifyWebhookSignature($payload, $signingSecret);

        $sanitized = [
            'contract_version' => self::CONTRACT_VERSION,
            'billing_window' => $billingWindow,
            'plan_tier' => $planTier,
            'currency' => $currency,
            'meter_events' => $deduplicatedEvents,
        ];

        if (array_key_exists('included_api_calls', $payload) && $payload['included_api_calls'] !== null) {
            $includedOverride = $payload['included_api_calls'];
            if (! is_numeric($includedOverride) || (int) $includedOverride < 0) {
                throw new ProdFeatureException(422, 'INVALID_INCLUDED_API_CALLS', 'included_api_calls must be an integer >= 0.', retryable: false);
            }
            $sanitized['included_api_calls'] = (int) $includedOverride;
        }

        if (array_key_exists('overage_unit_price_cents', $payload) && $payload['overage_unit_price_cents'] !== null) {
            $priceOverride = $payload['overage_unit_price_cents'];
            if (! is_numeric($priceOverride) || (int) $priceOverride < 0) {
                throw new ProdFeatureException(422, 'INVALID_OVERAGE_UNIT_PRICE', 'overage_unit_price_cents must be an integer >= 0.', retryable: false);
            }
            $sanitized['overage_unit_price_cents'] = (int) $priceOverride;
        }

        $deduplicatedCount = count($deduplicatedEvents);

        return [
            'payload' => $sanitized,
            'webhook_verification' => $webhookVerification,
            'dedup_stats' => [
                'raw_event_count' => $rawEventCount,
                'deduplicated_event_count' => $deduplicatedCount,
                'duplicate_events_dropped' => $rawEventCount - $deduplicatedCount,
            ],
        ];
    }

    /**
     * Verifies optional Stripe-style HMAC-SHA256 webhook signatures using constant-time hash_equals.
     * Supports raw 64-char hex or Stripe header format (`t=<ts>,v1=<hex>`).
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function verifyWebhookSignature(array $payload, string $signingSecret): array
    {
        $hasTimestamp = array_key_exists('webhook_timestamp', $payload) && $payload['webhook_timestamp'] !== null && $payload['webhook_timestamp'] !== '';
        $hasSignature = array_key_exists('webhook_signature', $payload) && $payload['webhook_signature'] !== null && $payload['webhook_signature'] !== '';
        $hasBody = array_key_exists('webhook_body', $payload) && $payload['webhook_body'] !== null && $payload['webhook_body'] !== '';

        if (! $hasTimestamp && ! $hasSignature && ! $hasBody) {
            return [
                'provided' => false,
                'verified' => false,
            ];
        }

        if (! $hasTimestamp || ! $hasSignature || ! $hasBody) {
            throw new ProdFeatureException(
                403,
                'INVALID_WEBHOOK_SIGNATURE',
                'Incomplete webhook signature envelope: webhook_timestamp, webhook_signature, and webhook_body are all required.',
                retryable: false,
            );
        }

        $rawTimestamp = $payload['webhook_timestamp'];
        if (! is_numeric($rawTimestamp) || (int) $rawTimestamp <= 0) {
            throw new ProdFeatureException(403, 'INVALID_WEBHOOK_SIGNATURE', 'Invalid webhook_timestamp.', retryable: false);
        }
        $timestamp = (int) $rawTimestamp;

        $rawSignature = trim((string) $payload['webhook_signature']);
        $webhookBody = (string) $payload['webhook_body'];

        $providedHex = $rawSignature;
        if (str_contains($rawSignature, 'v1=')) {
            $extracted = '';
            foreach (explode(',', $rawSignature) as $part) {
                $trimmed = trim($part);
                if (str_starts_with($trimmed, 'v1=')) {
                    $extracted = substr($trimmed, 3);
                    break;
                }
            }
            $providedHex = $extracted;
        }

        if ($providedHex === '') {
            throw new ProdFeatureException(403, 'INVALID_WEBHOOK_SIGNATURE', 'Webhook signature is empty or malformed.', retryable: false);
        }

        $signedPayload = $timestamp . '.' . $webhookBody;
        $expectedSignature = hash_hmac('sha256', $signedPayload, $signingSecret);

        if (! hash_equals($expectedSignature, strtolower($providedHex))) {
            throw new ProdFeatureException(
                403,
                'INVALID_WEBHOOK_SIGNATURE',
                'Webhook HMAC-SHA256 signature verification failed.',
                retryable: false,
            );
        }

        return [
            'provided' => true,
            'verified' => true,
            'timestamp' => $timestamp,
            'body_sha256' => hash('sha256', $webhookBody),
        ];
    }

    /**
     * @param  array<string, mixed>  $validated
     * @param  array<string, mixed>  $webhookVerification
     * @param  array{raw_event_count: int, deduplicated_event_count: int, duplicate_events_dropped: int}  $dedupStats
     * @return array{
     *     contract_version: string,
     *     billing_window: string,
     *     plan_tier: string,
     *     usage_summary: array<string, mixed>,
     *     billing: array{
     *         currency: string,
     *         base_price_cents: int,
     *         included_api_calls: int,
     *         overage_unit_price_cents: int,
     *         overage_units: int,
     *         overage_amount_cents: int,
     *         total_amount_cents: int
     *     },
     *     entitlement_check: array<string, mixed>,
     *     webhook_verification: array<string, mixed>,
     *     sla: array{entitlement_check_budget_ms: int, measured_ms: float, within_sla: bool},
     *     degraded_fallback_used: bool,
     *     fallback_mode: string
     * }
     */
    private function computeUsageAndEntitlements(
        array $validated,
        array $webhookVerification,
        array $dedupStats,
        string $tenantId,
        bool $degraded,
        int $startedAt,
    ): array {
        $planTier = (string) $validated['plan_tier'];
        $tierConfig = self::PLAN_TIERS[$planTier];

        $includedApiCalls = isset($validated['included_api_calls'])
            ? (int) $validated['included_api_calls']
            : $tierConfig['included_api_calls'];
        $overageUnitPriceCents = isset($validated['overage_unit_price_cents'])
            ? (int) $validated['overage_unit_price_cents']
            : $tierConfig['overage_unit_price_cents'];
        $basePriceCents = $tierConfig['base_price_cents'];

        /** @var array<int, array{event_id: string, metric: string, quantity: int}> $events */
        $events = is_array($validated['meter_events'] ?? null) ? $validated['meter_events'] : [];

        $totalUsageUnits = 0;
        /** @var array<string, int> $metricsBreakdown */
        $metricsBreakdown = [];
        /** @var array<int, string> $deduplicatedEventIds */
        $deduplicatedEventIds = [];

        foreach ($events as $event) {
            $qty = (int) $event['quantity'];
            $metric = (string) $event['metric'];
            $totalUsageUnits += $qty;
            $metricsBreakdown[$metric] = ($metricsBreakdown[$metric] ?? 0) + $qty;
            $deduplicatedEventIds[] = (string) $event['event_id'];
        }

        $overageUnits = max(0, $totalUsageUnits - $includedApiCalls);
        $overageAmountCents = $overageUnits * $overageUnitPriceCents;
        $totalAmountCents = $basePriceCents + $overageAmountCents;

        $elapsedMs = (hrtime(true) - $startedAt) / 1_000_000;
        $withinSla = $elapsedMs < (float) self::ENTITLEMENT_SLA_MS;
        $entitled = $tierConfig['overage_allowed'] || $overageUnits === 0;

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'billing_window' => (string) $validated['billing_window'],
            'plan_tier' => $planTier,
            'usage_summary' => [
                'billing_window' => (string) $validated['billing_window'],
                'total_usage_units' => $totalUsageUnits,
                'raw_event_count' => $dedupStats['raw_event_count'],
                'deduplicated_event_count' => $dedupStats['deduplicated_event_count'],
                'duplicate_events_dropped' => $dedupStats['duplicate_events_dropped'],
                'deduplicated_event_ids' => $deduplicatedEventIds,
                'metrics_breakdown' => $metricsBreakdown,
            ],
            'billing' => [
                'currency' => (string) $validated['currency'],
                'base_price_cents' => $basePriceCents,
                'included_api_calls' => $includedApiCalls,
                'overage_unit_price_cents' => $overageUnitPriceCents,
                'overage_units' => $overageUnits,
                'overage_amount_cents' => $overageAmountCents,
                'total_amount_cents' => $totalAmountCents,
            ],
            'entitlement_check' => [
                'tenant_id' => $tenantId,
                'plan_tier' => $planTier,
                'entitled' => $entitled,
                'overage_allowed' => $tierConfig['overage_allowed'],
                'remaining_included_units' => max(0, $includedApiCalls - $totalUsageUnits),
                'cache_source' => $degraded ? 'local_entitlement_snapshot' : 'live_entitlement_cache',
                'sla_budget_ms' => self::ENTITLEMENT_SLA_MS,
                'measured_ms' => round($elapsedMs, 3),
                'within_sla' => $withinSla,
            ],
            'webhook_verification' => $webhookVerification,
            'sla' => [
                'entitlement_check_budget_ms' => self::ENTITLEMENT_SLA_MS,
                'measured_ms' => round($elapsedMs, 3),
                'within_sla' => $withinSla,
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'local_entitlement_snapshot' : 'live_stripe_metering',
        ];
    }
}
