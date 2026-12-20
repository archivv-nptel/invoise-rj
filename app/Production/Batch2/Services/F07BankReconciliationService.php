<?php

declare(strict_types=1);

namespace App\Production\Batch2\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Repositories\F07BankReconciliationRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F07: Automated Bank Feed Reconciliation — Production Execution Kernel.
 *
 * Implements:
 *  - Deterministic bank-transaction-to-invoice reconciliation engine (exact, fuzzy+tolerance, partial allocation, exceptions)
 *  - Deterministic exponential jitter backoff schedule calculator for durable queue retries
 *  - Per-downstream-target circuit-breaker isolation via TenantResilienceGuard (5 consecutive failures / 30s)
 *  - Constant-time HMAC-SHA256 webhook signature verification (hash_equals -> 401 on tamper)
 *  - [SES-2] Per-tenant degraded-mode deterministic exact-match-only fallback
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409), CloudEvents 1.0, and SSE frames
 */
final class F07BankReconciliationService
{
    public const EVENT_TYPE = 'com.meridian.r20.automated_bank_feed_reconciliation.v1';
    public const SOURCE = '/api/v2/invoise_rj/automated-bank-feed-reconciliation';

    public function __construct(
        private readonly F07BankReconciliationRepository $repository,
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

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $webhookVerified = $this->verifyWebhookSignatureIfPresent($payload, $secret);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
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
        $feedTarget = $validated['feed_target'];
        $retrySchedule = $this->computeRetryBackoffSchedule(
            idempotencyKey: $idempotencyKey,
            maxAttempts: $validated['retry_policy']['max_attempts'],
            baseDelayMs: $validated['retry_policy']['base_delay_ms'],
            maxDelayMs: $validated['retry_policy']['max_delay_ms'],
        );

        if ($this->isTargetCircuitOpen($principal->tenantId, $feedTarget)) {
            throw new ProdFeatureException(
                503,
                'DOWNSTREAM_CIRCUIT_OPEN',
                sprintf('Circuit breaker is open for bank feed target "%s". Retry after cooldown.', $feedTarget),
                retryable: true,
                degradedFallbackUsed: false,
                details: [
                    'feed_target' => $feedTarget,
                    'retry_schedule' => $retrySchedule,
                ],
            );
        }

        if ($validated['simulate_feed_failure']) {
            $this->recordTargetFailure($principal->tenantId, $feedTarget);
            throw new ProdFeatureException(
                502,
                'BANK_FEED_UNAVAILABLE',
                sprintf('Downstream bank feed "%s" returned a transient error.', $feedTarget),
                retryable: true,
                degradedFallbackUsed: false,
                details: [
                    'feed_target' => $feedTarget,
                    'circuit_open' => $this->isTargetCircuitOpen($principal->tenantId, $feedTarget),
                    'retry_schedule' => $retrySchedule,
                ],
            );
        }

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $reconciled = $this->reconcileTransactions($validated, $degraded, $retrySchedule, $webhookVerified);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $reconciled,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f07_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $validated,
            result: $reconciled,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['transactions'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'feed_target' => $feedTarget,
                'matched_count' => $reconciled['summary']['matched_count'],
                'unmatched_count' => $reconciled['summary']['unmatched_count'],
                'degraded_fallback_used' => $degraded,
                'webhook_verified' => $webhookVerified,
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Bank reconciliation record not found.');
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $webhookVerified = $this->verifyWebhookSignatureIfPresent($payload, $secret);
        $validated = $this->validatePayload($payload);

        $retrySchedule = $this->computeRetryBackoffSchedule(
            idempotencyKey: $id . ':v' . ($expectedVersion + 1),
            maxAttempts: $validated['retry_policy']['max_attempts'],
            baseDelayMs: $validated['retry_policy']['base_delay_ms'],
            maxDelayMs: $validated['retry_policy']['max_delay_ms'],
        );

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $reconciled = $this->reconcileTransactions($validated, $degraded, $retrySchedule, $webhookVerified);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'version' => $expectedVersion + 1,
            'payload' => $validated,
            'result' => $reconciled,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $validated,
            result: $reconciled,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );
    }

    public function delete(AuthenticatedPrincipal $principal, string $id): void
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Bank reconciliation record not found.');
        }
    }

    public function consumedQuota(AuthenticatedPrincipal $principal): int
    {
        return $this->repository->getConsumedQuotaUnits($principal->tenantId);
    }

    /**
     * Records a downstream bank/PSP feed failure scoped to a single (tenant, target) circuit breaker.
     */
    public function recordTargetFailure(string $tenantId, string $feedTarget): void
    {
        $this->resilience->recordTenantFailure($this->targetCircuitKey($tenantId, $feedTarget));
    }

    /**
     * Returns true when the isolated circuit breaker for (tenant, feedTarget) is open.
     */
    public function isTargetCircuitOpen(string $tenantId, string $feedTarget): bool
    {
        return $this->resilience->isTenantDegraded($this->targetCircuitKey($tenantId, $feedTarget));
    }

    /**
     * Deterministic exponential backoff + HMAC-derived jitter schedule for durable queue retries.
     *
     * @return array<int, array{
     *   attempt: int,
     *   base_delay_ms: int,
     *   jitter_ms: int,
     *   total_delay_ms: int,
     *   idempotency_key: string
     * }>
     */
    public function computeRetryBackoffSchedule(
        string $idempotencyKey,
        int $maxAttempts = 5,
        int $baseDelayMs = 500,
        int $maxDelayMs = 30000,
    ): array {
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $boundedAttempts = max(1, min(10, $maxAttempts));
        $boundedBase = max(50, min(60000, $baseDelayMs));
        $boundedMax = max($boundedBase, min(300000, $maxDelayMs));

        $schedule = [];
        for ($attempt = 1; $attempt <= $boundedAttempts; $attempt++) {
            $exponent = min($attempt - 1, 20);
            $expDelay = min($boundedMax, $boundedBase * (1 << $exponent));
            $maxJitter = max(1, (int) floor($expDelay * 0.25));

            $hmac = InvoiseCrypto::hmacSha256($idempotencyKey . ':attempt:' . $attempt, $secret);
            $hashSlice = (int) hexdec(substr($hmac, 0, 7));
            $jitterMs = $hashSlice % ($maxJitter + 1);
            $totalDelayMs = min($boundedMax, $expDelay + $jitterMs);

            $schedule[] = [
                'attempt' => $attempt,
                'base_delay_ms' => $expDelay,
                'jitter_ms' => $jitterMs,
                'total_delay_ms' => $totalDelayMs,
                'idempotency_key' => $idempotencyKey,
            ];
        }

        return $schedule;
    }

    /**
     * Computes canonical HMAC-SHA256 webhook signature over payload excluding `webhook_signature`.
     *
     * @param  array<string, mixed>  $payload
     */
    public static function computeWebhookSignature(array $payload, string $secret): string
    {
        $unsigned = $payload;
        unset($unsigned['webhook_signature']);

        return InvoiseCrypto::canonicalPayloadChecksum($unsigned, $secret);
    }

    /**
     * Generates deterministic SSE (text/event-stream) frames for async reconciliation progress streaming.
     *
     * @return array<int, string>
     */
    public function buildSseFrames(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->get($principal, $id);
        $result = is_array($record['result'] ?? null) ? $record['result'] : [];
        $summary = is_array($result['summary'] ?? null) ? $result['summary'] : [];

        $steps = [
            [
                'stage' => 'ingested',
                'progress' => 25,
                'record_id' => $record['id'],
                'feed_target' => $result['feed_target'] ?? 'default_bank_feed',
            ],
            [
                'stage' => 'reconciled',
                'progress' => 70,
                'matched_count' => $summary['matched_count'] ?? 0,
                'unmatched_count' => $summary['unmatched_count'] ?? 0,
            ],
            [
                'stage' => $record['status'],
                'progress' => 100,
                'degraded_fallback_used' => (bool) ($record['degraded_fallback_used'] ?? false),
                'audit_checksum' => $record['audit_checksum'],
            ],
        ];

        $frames = [];
        foreach ($steps as $idx => $step) {
            $frames[] = sprintf(
                "id: %s-%d\nevent: reconciliation.progress\ndata: %s\n\n",
                (string) $record['id'],
                $idx + 1,
                json_encode($step, JSON_THROW_ON_ERROR),
            );
        }

        return $frames;
    }

    private function targetCircuitKey(string $tenantId, string $feedTarget): string
    {
        return $tenantId . '::feed_target::' . strtolower(trim($feedTarget));
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function verifyWebhookSignatureIfPresent(array $payload, string $secret): bool
    {
        if (! array_key_exists('webhook_signature', $payload) || $payload['webhook_signature'] === null) {
            return false;
        }

        $provided = $payload['webhook_signature'];
        if (! is_string($provided) || trim($provided) === '') {
            throw new ProdFeatureException(
                401,
                'INVALID_WEBHOOK_SIGNATURE',
                'Webhook signature must be a non-empty HMAC-SHA256 hex digest.',
                retryable: false,
            );
        }

        $expected = self::computeWebhookSignature($payload, $secret);
        if (! hash_equals($expected, strtolower(trim($provided)))) {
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
     * @param  array<string, mixed>  $payload
     * @return array{
     *   feed_target: string,
     *   tolerance_cents: int,
     *   fuzzy_min_similarity: float,
     *   simulate_feed_failure: bool,
     *   retry_policy: array{max_attempts: int, base_delay_ms: int, max_delay_ms: int},
     *   transactions: array<int, array{tx_id: string, amount_cents: int, currency: string, reference: string, booked_at: string}>,
     *   open_invoices: array<int, array{invoice_id: string, amount_cents: int, currency: string, reference: string, due_at: string}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $rawTarget = $payload['feed_target'] ?? 'default_bank_feed';
        if (! is_string($rawTarget) || trim($rawTarget) === '' || strlen(trim($rawTarget)) > 80) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'feed_target must be a non-empty string up to 80 characters.');
        }

        $toleranceCents = $payload['tolerance_cents'] ?? 0;
        if (! is_int($toleranceCents) || $toleranceCents < 0 || $toleranceCents > 100000) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'tolerance_cents must be an integer between 0 and 100000.');
        }

        $rawMinSim = $payload['fuzzy_min_similarity'] ?? 0.75;
        if (! is_numeric($rawMinSim) || (float) $rawMinSim < 0.5 || (float) $rawMinSim > 1.0) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'fuzzy_min_similarity must be between 0.5 and 1.0.');
        }

        $simulateFailure = (bool) ($payload['simulate_feed_failure'] ?? false);

        $rawRetry = is_array($payload['retry_policy'] ?? null) ? $payload['retry_policy'] : [];
        $maxAttempts = is_int($rawRetry['max_attempts'] ?? null) ? $rawRetry['max_attempts'] : 5;
        $baseDelayMs = is_int($rawRetry['base_delay_ms'] ?? null) ? $rawRetry['base_delay_ms'] : 500;
        $maxDelayMs = is_int($rawRetry['max_delay_ms'] ?? null) ? $rawRetry['max_delay_ms'] : 30000;
        if ($maxAttempts < 1 || $maxAttempts > 10 || $baseDelayMs < 50 || $baseDelayMs > 60000 || $maxDelayMs < $baseDelayMs || $maxDelayMs > 300000) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'retry_policy parameters are out of bounded range.');
        }

        $rawTxs = $payload['transactions'] ?? null;
        if (! is_array($rawTxs) || $rawTxs === [] || count($rawTxs) > 500) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'transactions must contain between 1 and 500 items.');
        }

        $transactions = [];
        foreach ($rawTxs as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', "transactions[{$idx}] must be an object.");
            }
            $txId = $item['tx_id'] ?? null;
            $amount = $item['amount_cents'] ?? null;
            $currency = $item['currency'] ?? null;
            $reference = $item['reference'] ?? '';
            $bookedAt = $item['booked_at'] ?? null;

            if (
                ! is_string($txId) || trim($txId) === ''
                || ! is_int($amount) || $amount <= 0
                || ! is_string($currency) || preg_match('/^[A-Z]{3}$/', strtoupper(trim($currency))) !== 1
                || ! is_string($reference)
                || ! is_string($bookedAt) || trim($bookedAt) === ''
            ) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    "transactions[{$idx}] requires tx_id, positive integer amount_cents, 3-letter currency, string reference, and booked_at.",
                );
            }

            $transactions[] = [
                'tx_id' => trim($txId),
                'amount_cents' => $amount,
                'currency' => strtoupper(trim($currency)),
                'reference' => trim($reference),
                'booked_at' => trim($bookedAt),
            ];
        }

        $rawInvoices = $payload['open_invoices'] ?? [];
        if (! is_array($rawInvoices) || count($rawInvoices) > 500) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'open_invoices must be an array of at most 500 items.');
        }

        $openInvoices = [];
        foreach ($rawInvoices as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', "open_invoices[{$idx}] must be an object.");
            }
            $invId = $item['invoice_id'] ?? null;
            $amount = $item['amount_cents'] ?? null;
            $currency = $item['currency'] ?? null;
            $reference = $item['reference'] ?? null;
            $dueAt = $item['due_at'] ?? null;

            if (
                ! is_string($invId) || trim($invId) === ''
                || ! is_int($amount) || $amount <= 0
                || ! is_string($currency) || preg_match('/^[A-Z]{3}$/', strtoupper(trim($currency))) !== 1
                || ! is_string($reference) || trim($reference) === ''
                || ! is_string($dueAt) || trim($dueAt) === ''
            ) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    "open_invoices[{$idx}] requires invoice_id, positive integer amount_cents, 3-letter currency, non-empty reference, and due_at.",
                );
            }

            $openInvoices[] = [
                'invoice_id' => trim($invId),
                'amount_cents' => $amount,
                'currency' => strtoupper(trim($currency)),
                'reference' => trim($reference),
                'due_at' => trim($dueAt),
            ];
        }

        return [
            'feed_target' => trim($rawTarget),
            'tolerance_cents' => $toleranceCents,
            'fuzzy_min_similarity' => (float) $rawMinSim,
            'simulate_feed_failure' => $simulateFailure,
            'retry_policy' => [
                'max_attempts' => $maxAttempts,
                'base_delay_ms' => $baseDelayMs,
                'max_delay_ms' => $maxDelayMs,
            ],
            'transactions' => $transactions,
            'open_invoices' => $openInvoices,
        ];
    }

    /**
     * @param  array{
     *   feed_target: string,
     *   tolerance_cents: int,
     *   fuzzy_min_similarity: float,
     *   simulate_feed_failure: bool,
     *   retry_policy: array{max_attempts: int, base_delay_ms: int, max_delay_ms: int},
     *   transactions: array<int, array{tx_id: string, amount_cents: int, currency: string, reference: string, booked_at: string}>,
     *   open_invoices: array<int, array{invoice_id: string, amount_cents: int, currency: string, reference: string, due_at: string}>
     * }  $validated
     * @param  array<int, array{attempt: int, base_delay_ms: int, jitter_ms: int, total_delay_ms: int, idempotency_key: string}>  $retrySchedule
     * @return array<string, mixed>
     */
    private function reconcileTransactions(
        array $validated,
        bool $degraded,
        array $retrySchedule,
        bool $webhookVerified,
    ): array {
        /** @var array<string, array{invoice_id: string, amount_cents: int, remaining_cents: int, currency: string, reference: string, due_at: string}> $invoiceState */
        $invoiceState = [];
        foreach ($validated['open_invoices'] as $inv) {
            $invoiceState[$inv['invoice_id']] = [
                'invoice_id' => $inv['invoice_id'],
                'amount_cents' => $inv['amount_cents'],
                'remaining_cents' => $inv['amount_cents'],
                'currency' => $inv['currency'],
                'reference' => $inv['reference'],
                'due_at' => $inv['due_at'],
            ];
        }
        ksort($invoiceState);

        $matched = [];
        $unmatched = [];
        $exactCount = 0;
        $fuzzyCount = 0;
        $partialCount = 0;
        $totalReconciledCents = 0;
        $totalUnmatchedCents = 0;

        foreach ($validated['transactions'] as $tx) {
            $txRefUpper = strtoupper($tx['reference']);
            $matchedEntry = null;

            // Stage 1: Exact reference + exact amount + currency match (always enabled, including degraded mode)
            if ($txRefUpper !== '') {
                foreach ($invoiceState as $invId => $inv) {
                    if (
                        $inv['remaining_cents'] > 0
                        && $inv['currency'] === $tx['currency']
                        && $inv['remaining_cents'] === $tx['amount_cents']
                        && strtoupper($inv['reference']) === $txRefUpper
                    ) {
                        $invoiceState[$invId]['remaining_cents'] = 0;
                        $exactCount++;
                        $totalReconciledCents += $tx['amount_cents'];
                        $matchedEntry = [
                            'tx_id' => $tx['tx_id'],
                            'invoice_id' => $invId,
                            'match_type' => 'exact',
                            'match_score' => 1.0,
                            'currency' => $tx['currency'],
                            'tx_amount_cents' => $tx['amount_cents'],
                            'allocated_cents' => $tx['amount_cents'],
                            'variance_cents' => 0,
                            'remaining_invoice_cents' => 0,
                        ];
                        break;
                    }
                }
            }

            // Stage 2: Fuzzy reference + configurable cents tolerance match (disabled in degraded fallback)
            if ($matchedEntry === null && ! $degraded) {
                $bestInvId = null;
                $bestScore = -1.0;
                $bestVariance = 0;

                foreach ($invoiceState as $invId => $inv) {
                    if ($inv['remaining_cents'] <= 0 || $inv['currency'] !== $tx['currency']) {
                        continue;
                    }

                    $diff = abs($inv['remaining_cents'] - $tx['amount_cents']);
                    if ($diff > $validated['tolerance_cents']) {
                        continue;
                    }

                    $refSim = $this->referenceSimilarity($tx['reference'], $inv['reference']);
                    if ($refSim < $validated['fuzzy_min_similarity']) {
                        continue;
                    }

                    $amtSim = max(0.0, 1.0 - ($diff / $inv['remaining_cents']));
                    $score = round(($refSim * 0.7) + ($amtSim * 0.3), 4);

                    if ($score > $bestScore) {
                        $bestScore = $score;
                        $bestInvId = $invId;
                        $bestVariance = $tx['amount_cents'] - $inv['remaining_cents'];
                    }
                }

                if ($bestInvId !== null) {
                    $allocated = min($tx['amount_cents'], $invoiceState[$bestInvId]['remaining_cents']);
                    $invoiceState[$bestInvId]['remaining_cents'] = 0;
                    $fuzzyCount++;
                    $totalReconciledCents += $allocated;
                    $matchedEntry = [
                        'tx_id' => $tx['tx_id'],
                        'invoice_id' => $bestInvId,
                        'match_type' => 'fuzzy_tolerance',
                        'match_score' => $bestScore,
                        'currency' => $tx['currency'],
                        'tx_amount_cents' => $tx['amount_cents'],
                        'allocated_cents' => $allocated,
                        'variance_cents' => $bestVariance,
                        'remaining_invoice_cents' => 0,
                    ];
                }
            }

            // Stage 3: Partial payment allocation (disabled in degraded fallback)
            if ($matchedEntry === null && ! $degraded) {
                $bestInvId = null;
                $bestScore = -1.0;

                foreach ($invoiceState as $invId => $inv) {
                    if (
                        $inv['remaining_cents'] <= 0
                        || $inv['currency'] !== $tx['currency']
                        || $tx['amount_cents'] >= $inv['remaining_cents']
                    ) {
                        continue;
                    }

                    $refSim = $this->referenceSimilarity($tx['reference'], $inv['reference']);
                    if ($refSim < $validated['fuzzy_min_similarity']) {
                        continue;
                    }

                    $coverageRatio = $tx['amount_cents'] / $inv['remaining_cents'];
                    $score = round(($refSim * 0.6) + ($coverageRatio * 0.4), 4);

                    if ($score > $bestScore) {
                        $bestScore = $score;
                        $bestInvId = $invId;
                    }
                }

                if ($bestInvId !== null) {
                    $newRemaining = $invoiceState[$bestInvId]['remaining_cents'] - $tx['amount_cents'];
                    $invoiceState[$bestInvId]['remaining_cents'] = $newRemaining;
                    $partialCount++;
                    $totalReconciledCents += $tx['amount_cents'];
                    $matchedEntry = [
                        'tx_id' => $tx['tx_id'],
                        'invoice_id' => $bestInvId,
                        'match_type' => 'partial_allocation',
                        'match_score' => $bestScore,
                        'currency' => $tx['currency'],
                        'tx_amount_cents' => $tx['amount_cents'],
                        'allocated_cents' => $tx['amount_cents'],
                        'variance_cents' => 0,
                        'remaining_invoice_cents' => $newRemaining,
                    ];
                }
            }

            if ($matchedEntry !== null) {
                $matched[] = $matchedEntry;
            } else {
                $totalUnmatchedCents += $tx['amount_cents'];
                $hasCurrencyCandidate = false;
                foreach ($invoiceState as $inv) {
                    if ($inv['currency'] === $tx['currency'] && $inv['remaining_cents'] > 0) {
                        $hasCurrencyCandidate = true;
                        break;
                    }
                }

                $reason = $degraded
                    ? 'DEGRADED_EXACT_MATCH_ONLY_NO_MATCH'
                    : ($hasCurrencyCandidate ? 'NO_QUALIFYING_INVOICE_MATCH' : 'CURRENCY_MISMATCH');

                $unmatched[] = [
                    'tx_id' => $tx['tx_id'],
                    'amount_cents' => $tx['amount_cents'],
                    'currency' => $tx['currency'],
                    'reference' => $tx['reference'],
                    'booked_at' => $tx['booked_at'],
                    'reason' => $reason,
                    'match_score' => 0.0,
                ];
            }
        }

        $openBalances = [];
        foreach ($invoiceState as $inv) {
            $openBalances[] = [
                'invoice_id' => $inv['invoice_id'],
                'currency' => $inv['currency'],
                'original_amount_cents' => $inv['amount_cents'],
                'remaining_cents' => $inv['remaining_cents'],
                'status' => $inv['remaining_cents'] === 0 ? 'settled' : ($inv['remaining_cents'] < $inv['amount_cents'] ? 'partially_paid' : 'open'),
            ];
        }

        return [
            'feed_target' => $validated['feed_target'],
            'execution_mode' => $degraded ? 'deterministic_exact_match_fallback' : 'full_reconciliation_engine_v1',
            'degraded_fallback_used' => $degraded,
            'webhook_verified' => $webhookVerified,
            'matched' => $matched,
            'unmatched_exceptions' => $unmatched,
            'open_invoice_balances' => $openBalances,
            'summary' => [
                'total_transactions' => count($validated['transactions']),
                'matched_count' => count($matched),
                'exact_match_count' => $exactCount,
                'fuzzy_match_count' => $fuzzyCount,
                'partial_allocation_count' => $partialCount,
                'unmatched_count' => count($unmatched),
                'total_reconciled_cents' => $totalReconciledCents,
                'total_unmatched_cents' => $totalUnmatchedCents,
            ],
            'retry_schedule' => $retrySchedule,
        ];
    }

    private function referenceSimilarity(string $txRef, string $invRef): float
    {
        $normTx = preg_replace('/[^A-Z0-9]/', '', strtoupper($txRef)) ?? '';
        $normInv = preg_replace('/[^A-Z0-9]/', '', strtoupper($invRef)) ?? '';

        if ($normTx === '' || $normInv === '') {
            return 0.0;
        }

        if ($normTx === $normInv) {
            return 0.98;
        }

        if (str_contains($normTx, $normInv) || str_contains($normInv, $normTx)) {
            $shorter = min(strlen($normTx), strlen($normInv));
            $longer = max(strlen($normTx), strlen($normInv));

            return round(max(0.85, $shorter / $longer), 4);
        }

        $a = substr($normTx, 0, 255);
        $b = substr($normInv, 0, 255);
        $maxLen = max(strlen($a), strlen($b));
        $distance = levenshtein($a, $b);

        return round(max(0.0, 1.0 - ($distance / $maxLen)), 4);
    }
}
