<?php

declare(strict_types=1);

namespace App\Production\Batch6\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Repositories\F26EmailEdgeRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F26: R25 Branded Email Edge & Inbound Reply Pipe — Production Execution Kernel.
 *
 * Contract: OWN-18 (contracts.download.rpc.v1)
 * Implements:
 *  - Signed DKIM-style canonical header+body HMAC-SHA256 dispatch & MTA-STS policy validation
 *  - Strict CRLF / email header-injection rejection
 *  - Cryptographically authenticated inbound reply-pipe token verification (hash_equals)
 *  - Server-measured enqueue latency against < 120ms SLA target
 *  - [SES-2] deterministic local outbox staging fallback when tenant relay is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F26EmailEdgeService
{
    public const EVENT_TYPE = 'com.meridian.r20.r25_branded_email_edge_inbound_reply_pipe.v1';
    public const SOURCE = '/api/v2/invoise_rj/r25-branded-email-edge-inbound-reply-pipe';
    public const CONTRACT_VERSION = 'contracts.download.rpc.v1';
    private const SLA_ENQUEUE_MAX_MS = 120;

    public function __construct(
        private readonly F26EmailEdgeRepository $repository,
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
        $computed = $this->processEmailEdge($validated, $principal->tenantId, $degraded, $secret, $startedAt);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f26_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'degraded_outbox_staged' : 'enqueued',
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
                'direction' => $validated['direction'],
                'from_domain' => $validated['from_domain'],
                'mta_sts_mode' => $validated['mta_sts_mode'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Email edge delivery record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Email edge delivery record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->processEmailEdge($validated, $principal->tenantId, $degraded, $secret, $startedAt);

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
            status: $degraded ? 'degraded_outbox_staged' : 'enqueued',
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
     * Soft-deletes the record without refunding immutable quota ledger and blocks resurrection.
     *
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Email edge delivery record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Generates a valid HMAC-SHA256 inbound reply token for a tenant + thread pair.
     */
    public static function mintReplyToken(string $tenantId, string $threadId, string $secret): string
    {
        return hash_hmac('sha256', $tenantId . '|reply|' . $threadId, $secret);
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   direction: string,
     *   from_email: string,
     *   from_domain: string,
     *   to_email: string,
     *   subject: string,
     *   body_text: string,
     *   dkim_selector: string,
     *   mta_sts_mode: string,
     *   thread_id: string,
     *   inbound_reply_token: ?string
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

        $direction = strtolower(trim((string) ($payload['direction'] ?? 'outbound')));
        if (! in_array($direction, ['outbound', 'inbound_reply'], true)) {
            throw new ProdFeatureException(400, 'INVALID_DIRECTION', 'direction must be outbound or inbound_reply.', retryable: false);
        }

        $fromEmail = trim((string) ($payload['from_email'] ?? ''));
        $toEmail = trim((string) ($payload['to_email'] ?? ''));
        $subject = (string) ($payload['subject'] ?? '');
        $bodyText = (string) ($payload['body_text'] ?? '');
        $dkimSelector = trim((string) ($payload['dkim_selector'] ?? 'invoise2026'));
        $mtaStsMode = strtolower(trim((string) ($payload['mta_sts_mode'] ?? 'enforce')));
        $threadId = trim((string) ($payload['thread_id'] ?? ''));
        $inboundToken = isset($payload['inbound_reply_token']) ? trim((string) $payload['inbound_reply_token']) : null;

        foreach (['from_email' => $fromEmail, 'to_email' => $toEmail, 'subject' => $subject, 'dkim_selector' => $dkimSelector, 'thread_id' => $threadId] as $field => $val) {
            if (preg_match('/[\r\n\0]/', $val) === 1) {
                throw new ProdFeatureException(
                    400,
                    'HEADER_INJECTION_DETECTED',
                    "CRLF or null byte injection rejected in field '{$field}'.",
                    retryable: false,
                );
            }
        }

        if (filter_var($fromEmail, FILTER_VALIDATE_EMAIL) === false || filter_var($toEmail, FILTER_VALIDATE_EMAIL) === false) {
            throw new ProdFeatureException(400, 'INVALID_EMAIL_ADDRESS', 'Valid from_email and to_email addresses are required.', retryable: false);
        }

        if (trim($subject) === '' || trim($bodyText) === '' || $threadId === '') {
            throw new ProdFeatureException(400, 'MISSING_EMAIL_FIELDS', 'subject, body_text, and thread_id are required.', retryable: false);
        }

        if (! in_array($mtaStsMode, ['enforce', 'testing'], true)) {
            throw new ProdFeatureException(400, 'INVALID_MTA_STS_MODE', 'mta_sts_mode must be enforce or testing (none is rejected).', retryable: false);
        }

        if (! preg_match('/^[a-zA-Z0-9._-]{2,63}$/', $dkimSelector)) {
            throw new ProdFeatureException(400, 'INVALID_DKIM_SELECTOR', 'dkim_selector must be 2..63 safe DNS label characters.', retryable: false);
        }

        $atPos = strrpos($fromEmail, '@');
        $fromDomain = $atPos !== false ? strtolower(substr($fromEmail, $atPos + 1)) : '';
        if ($fromDomain === '') {
            throw new ProdFeatureException(400, 'INVALID_FROM_DOMAIN', 'Unable to extract sender domain.', retryable: false);
        }

        if ($direction === 'inbound_reply' && ($inboundToken === null || $inboundToken === '')) {
            throw new ProdFeatureException(400, 'MISSING_REPLY_TOKEN', 'inbound_reply_token is required for inbound_reply direction.', retryable: false);
        }

        return [
            'contract_version' => $contractVersion,
            'direction' => $direction,
            'from_email' => $fromEmail,
            'from_domain' => $fromDomain,
            'to_email' => $toEmail,
            'subject' => trim($subject),
            'body_text' => $bodyText,
            'dkim_selector' => $dkimSelector,
            'mta_sts_mode' => $mtaStsMode,
            'thread_id' => $threadId,
            'inbound_reply_token' => $inboundToken,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   direction: string,
     *   from_email: string,
     *   from_domain: string,
     *   to_email: string,
     *   subject: string,
     *   body_text: string,
     *   dkim_selector: string,
     *   mta_sts_mode: string,
     *   thread_id: string,
     *   inbound_reply_token: ?string
     * }  $validated
     * @return array<string, mixed>
     */
    private function processEmailEdge(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
        int $startedAt,
    ): array {
        $expectedReplyToken = self::mintReplyToken($tenantId, $validated['thread_id'], $secret);

        if ($validated['direction'] === 'inbound_reply') {
            $provided = (string) ($validated['inbound_reply_token'] ?? '');
            if (! hash_equals($expectedReplyToken, $provided)) {
                throw new ProdFeatureException(
                    403,
                    'INVALID_INBOUND_REPLY_TOKEN',
                    'Inbound reply pipe token failed constant-time HMAC verification.',
                    retryable: false,
                );
            }
        }

        $bodyHash = base64_encode(hash('sha256', $validated['body_text'], true));
        $canonicalHeaders = sprintf(
            "from:%s\nto:%s\nsubject:%s\nthread:%s\nbh:%s",
            $validated['from_email'],
            $validated['to_email'],
            $validated['subject'],
            $validated['thread_id'],
            $bodyHash,
        );
        $dkimSignature = hash_hmac('sha256', $tenantId . '|' . $validated['dkim_selector'] . '|' . $canonicalHeaders, $secret);

        $enqueueMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return [
            'contract_version' => $validated['contract_version'],
            'direction' => $validated['direction'],
            'thread_id' => $validated['thread_id'],
            'reply_to_address' => sprintf('reply+%s@%s', substr($expectedReplyToken, 0, 16), $validated['from_domain']),
            'reply_token_verified' => $validated['direction'] === 'inbound_reply',
            'dkim' => [
                'algorithm' => 'hmac-sha256',
                'selector' => $validated['dkim_selector'],
                'domain' => $validated['from_domain'],
                'body_hash_sha256_b64' => $bodyHash,
                'signature_hex' => $dkimSignature,
            ],
            'mta_sts' => [
                'mode' => $validated['mta_sts_mode'],
                'tls_required' => true,
                'relay_dispatched' => ! $degraded,
            ],
            'outbox_staged' => $degraded,
            'sla' => [
                'target_enqueue_ms' => self::SLA_ENQUEUE_MAX_MS,
                'measured_enqueue_ms' => $enqueueMs,
                'sla_met' => $enqueueMs < self::SLA_ENQUEUE_MAX_MS,
            ],
        ];
    }
}
