<?php

declare(strict_types=1);

namespace App\Production\Batch3\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Repositories\F13WorkflowBridgeRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F13: R03 CloudEvents & Durable Workflow Bridge — Production Execution Kernel.
 *
 * Implements:
 *  - OWN-05 (contracts.workflow.cloudevents.v1) strict CloudEvents 1.0 envelope validator
 *  - SSRF-safe HTTPS webhook target URL validator (blocks localhost, .local, .internal,
 *    loopback 127.x, link-local 169.254.x, RFC1918 private ranges, IPv6 ::1, and CRLF)
 *  - Transactional outbox polling & durable workflow dispatch state machine
 *    (enqueued -> dispatched -> acknowledged | dead_lettered when attempt_count >= max_attempts)
 *  - Deterministic outbox sequence metadata & HMAC-SHA256 delivery signatures (hash_equals)
 *  - [SES-2] deterministic local outbox spool fallback when tenant is degraded
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409),
 *    and immutable usage/quota ledger preservation across soft deletes
 */
final class F13WorkflowBridgeService
{
    public const EVENT_TYPE = 'com.meridian.r20.r03_cloudevents_durable_workflow_bridge.v1';
    public const SOURCE = '/api/v2/invoise_rj/r03-cloudevents-durable-workflow-bridge';
    public const CONTRACT_ID = 'OWN-05';
    public const CONTRACT_SCHEMA = 'contracts.workflow.cloudevents.v1';
    public const MIN_MAX_ATTEMPTS = 1;
    public const MAX_MAX_ATTEMPTS = 10;

    /** @var array<int, string> */
    private const VALID_STATUSES = [
        'enqueued',
        'dispatched',
        'acknowledged',
        'dead_lettered',
        'spooled_degraded',
    ];

    /** @var array<string, array<int, string>> */
    private const ALLOWED_TRANSITIONS = [
        'enqueued' => ['enqueued', 'dispatched', 'dead_lettered', 'spooled_degraded'],
        'spooled_degraded' => ['enqueued', 'dispatched', 'dead_lettered', 'spooled_degraded'],
        'dispatched' => ['dispatched', 'acknowledged', 'dead_lettered', 'spooled_degraded'],
        'acknowledged' => [],
        'dead_lettered' => [],
    ];

    public function __construct(
        private readonly F13WorkflowBridgeRepository $repository,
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

        $validated = $this->validatePayload($payload, $principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);

        $initialStatus = $this->resolveInitialStatus($validated, $degraded);
        $attemptCount = (int) $validated['attempt_count'];
        $maxAttempts = (int) $validated['max_attempts'];

        $computed = $this->buildOutboxResult(
            tenantId: $principal->tenantId,
            idempotencyKey: $idempotencyKey,
            validated: $validated,
            status: $initialStatus,
            attemptCount: $attemptCount,
            maxAttempts: $maxAttempts,
            sequenceVersion: 1,
            degraded: $degraded,
            secret: $secret,
        );

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f13_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $initialStatus,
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
                'contract_id' => self::CONTRACT_ID,
                'contract_schema' => self::CONTRACT_SCHEMA,
                'status' => $record['status'],
                'workflow_id' => $validated['workflow_id'],
                'sequence_key' => $computed['outbox']['sequence_key'],
                'attempt_count' => $attemptCount,
                'max_attempts' => $maxAttempts,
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
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Workflow bridge outbox record not found.', retryable: false);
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

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Workflow bridge outbox record not found.', retryable: false);
        }

        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $mergedPayload = array_merge($existingPayload, $payload);
        $validated = $this->validatePayload($mergedPayload, $principal->tenantId);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);

        $currentStatus = (string) $existing['status'];
        $existingOutbox = is_array($existing['result']['outbox'] ?? null) ? $existing['result']['outbox'] : [];
        $previousAttempts = isset($existingOutbox['attempt_count']) && is_numeric($existingOutbox['attempt_count'])
            ? (int) $existingOutbox['attempt_count']
            : 0;

        $requestedStatus = $this->resolveRequestedUpdateStatus($payload, $currentStatus);
        $this->assertValidTransition($currentStatus, $requestedStatus);

        $maxAttempts = (int) $validated['max_attempts'];
        $attemptCount = $this->resolveNextAttemptCount($payload, $requestedStatus, $previousAttempts);

        $nextStatus = $this->computeNextStatus($requestedStatus, $attemptCount, $maxAttempts, $degraded);
        $validated['attempt_count'] = $attemptCount;
        $validated['dispatch_status'] = $nextStatus;

        $computed = $this->buildOutboxResult(
            tenantId: $principal->tenantId,
            idempotencyKey: (string) $existing['idempotency_key'],
            validated: $validated,
            status: $nextStatus,
            attemptCount: $attemptCount,
            maxAttempts: $maxAttempts,
            sequenceVersion: $expectedVersion + 1,
            degraded: $degraded,
            secret: $secret,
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
            status: $nextStatus,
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
                'contract_id' => self::CONTRACT_ID,
                'contract_schema' => self::CONTRACT_SCHEMA,
                'previous_status' => $currentStatus,
                'status' => $updated['status'],
                'version' => $updated['version'],
                'attempt_count' => $attemptCount,
                'max_attempts' => $maxAttempts,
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
        if (! $this->repository->softDelete($principal->tenantId, $id)) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Workflow bridge outbox record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_units_preserved' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Constant-time verification of the outbox HMAC-SHA256 delivery signature.
     *
     * @param  array<string, mixed>  $record
     */
    public function verifyDeliverySignature(array $record, string $providedSignature, string $secret): bool
    {
        if ($providedSignature === '') {
            return false;
        }

        $payload = is_array($record['payload'] ?? null) ? $record['payload'] : [];
        $result = is_array($record['result'] ?? null) ? $record['result'] : [];
        $outbox = is_array($result['outbox'] ?? null) ? $result['outbox'] : [];

        $tenantId = (string) ($record['tenant_id'] ?? '');
        $workflowId = (string) ($payload['workflow_id'] ?? '');
        $eventType = (string) ($payload['event_type'] ?? '');
        $source = (string) ($payload['source'] ?? '');
        $subject = (string) ($payload['subject'] ?? '');
        $targetUrl = (string) ($payload['target_url'] ?? '');
        $sequenceKey = (string) ($outbox['sequence_key'] ?? '');
        $attemptCount = isset($outbox['attempt_count']) && is_numeric($outbox['attempt_count'])
            ? (int) $outbox['attempt_count']
            : 0;

        $expected = $this->computeDeliverySignature(
            tenantId: $tenantId,
            workflowId: $workflowId,
            eventType: $eventType,
            source: $source,
            subject: $subject,
            targetUrl: $targetUrl,
            sequenceKey: $sequenceKey,
            attemptCount: $attemptCount,
            secret: $secret,
        );

        return hash_equals($expected, strtolower($providedSignature));
    }

    /**
     * Validates OWN-05 (contracts.workflow.cloudevents.v1) CloudEvents 1.0 envelope,
     * SSRF-safe webhook target URL, and retry policy bounds.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validatePayload(array $payload, string $tenantId): array
    {
        $contractSchema = isset($payload['contract_schema']) && is_string($payload['contract_schema'])
            ? trim($payload['contract_schema'])
            : self::CONTRACT_SCHEMA;
        if ($contractSchema !== self::CONTRACT_SCHEMA) {
            throw new ProdFeatureException(
                400,
                'CONTRACT_SCHEMA_MISMATCH',
                sprintf('Contract %s requires schema %s.', self::CONTRACT_ID, self::CONTRACT_SCHEMA),
                retryable: false,
            );
        }

        $specversion = isset($payload['specversion']) && is_string($payload['specversion'])
            ? trim($payload['specversion'])
            : '';
        if ($specversion !== '1.0') {
            throw new ProdFeatureException(
                400,
                'INVALID_CLOUDEVENT_ENVELOPE',
                'CloudEvents specversion must equal "1.0".',
                retryable: false,
            );
        }

        $eventType = isset($payload['event_type']) && is_string($payload['event_type'])
            ? trim($payload['event_type'])
            : '';
        if ($eventType === '' || strlen($eventType) > 160) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLOUDEVENT_ENVELOPE',
                'event_type is required (1..160 chars).',
                retryable: false,
            );
        }

        $source = isset($payload['source']) && is_string($payload['source'])
            ? trim($payload['source'])
            : '';
        if ($source === '' || strlen($source) > 256) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLOUDEVENT_ENVELOPE',
                'source is required (1..256 chars).',
                retryable: false,
            );
        }

        $subject = isset($payload['subject']) && is_string($payload['subject'])
            ? trim($payload['subject'])
            : '';
        if ($subject === '' || strlen($subject) > 128) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLOUDEVENT_ENVELOPE',
                'subject is required (1..128 chars).',
                retryable: false,
            );
        }

        $workflowId = isset($payload['workflow_id']) && is_string($payload['workflow_id'])
            ? trim($payload['workflow_id'])
            : '';
        if ($workflowId === '' || strlen($workflowId) > 128) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLOUDEVENT_ENVELOPE',
                'workflow_id is required (1..128 chars).',
                retryable: false,
            );
        }

        $eventData = $payload['event_data'] ?? null;
        if (! is_array($eventData)) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLOUDEVENT_ENVELOPE',
                'event_data must be a JSON object/array.',
                retryable: false,
            );
        }

        $targetUrl = isset($payload['target_url']) && is_string($payload['target_url'])
            ? $payload['target_url']
            : '';
        $validatedUrl = $this->validateSsrfSafeTargetUrl($targetUrl);

        $maxAttemptsRaw = $payload['max_attempts'] ?? 3;
        if (! is_numeric($maxAttemptsRaw) || (int) $maxAttemptsRaw < self::MIN_MAX_ATTEMPTS || (int) $maxAttemptsRaw > self::MAX_MAX_ATTEMPTS) {
            throw new ProdFeatureException(
                400,
                'INVALID_RETRY_POLICY',
                'max_attempts must be an integer between 1 and 10.',
                retryable: false,
            );
        }
        $maxAttempts = (int) $maxAttemptsRaw;

        $attemptCountRaw = $payload['attempt_count'] ?? 0;
        if (! is_numeric($attemptCountRaw) || (int) $attemptCountRaw < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_RETRY_POLICY',
                'attempt_count must be a non-negative integer.',
                retryable: false,
            );
        }
        $attemptCount = (int) $attemptCountRaw;

        $datacontenttype = isset($payload['datacontenttype']) && is_string($payload['datacontenttype']) && trim($payload['datacontenttype']) !== ''
            ? trim($payload['datacontenttype'])
            : 'application/json';

        return [
            'tenant_id' => $tenantId,
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'specversion' => '1.0',
            'event_type' => $eventType,
            'source' => $source,
            'subject' => $subject,
            'workflow_id' => $workflowId,
            'datacontenttype' => $datacontenttype,
            'event_data' => $eventData,
            'target_url' => $validatedUrl,
            'max_attempts' => $maxAttempts,
            'attempt_count' => $attemptCount,
        ];
    }

    /**
     * Enforces SSRF-safe HTTPS webhook URL rules:
     *  - Rejects CRLF and control characters
     *  - Requires https:// scheme
     *  - Blocks localhost, .local, .internal, loopback (127.x.x.x), link-local (169.254.x.x),
     *    private RFC1918 (10.x, 172.16-31.x, 192.168.x), IPv6 loopback (::1), and private IPv6 ranges
     */
    private function validateSsrfSafeTargetUrl(string $rawUrl): string
    {
        if ($rawUrl === '' || preg_match('/[\r\n\x00-\x1F\x7F]/', $rawUrl) === 1) {
            throw new ProdFeatureException(
                400,
                'SSRF_BLOCKED',
                'target_url is required and must not contain CRLF or control characters.',
                retryable: false,
            );
        }

        $trimmed = trim($rawUrl);
        if (strlen($trimmed) > 2048) {
            throw new ProdFeatureException(400, 'SSRF_BLOCKED', 'target_url exceeds maximum length.', retryable: false);
        }

        $parts = parse_url($trimmed);
        if (! is_array($parts)) {
            throw new ProdFeatureException(400, 'SSRF_BLOCKED', 'target_url is malformed.', retryable: false);
        }

        $scheme = isset($parts['scheme']) ? strtolower($parts['scheme']) : '';
        if ($scheme !== 'https') {
            throw new ProdFeatureException(
                400,
                'SSRF_BLOCKED',
                'target_url must use the https:// scheme.',
                retryable: false,
            );
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new ProdFeatureException(
                400,
                'SSRF_BLOCKED',
                'target_url must not contain embedded credentials.',
                retryable: false,
            );
        }

        $rawHost = $parts['host'] ?? '';
        if ($rawHost === '') {
            throw new ProdFeatureException(400, 'SSRF_BLOCKED', 'target_url must specify a valid host.', retryable: false);
        }

        $host = strtolower(rtrim(trim($rawHost, '[]'), '.'));
        if ($host === '') {
            throw new ProdFeatureException(400, 'SSRF_BLOCKED', 'target_url host is empty.', retryable: false);
        }

        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || $host === 'local'
            || str_ends_with($host, '.local')
            || $host === 'internal'
            || str_ends_with($host, '.internal')
            || $host === '::1'
            || $host === '0:0:0:0:0:0:0:1'
        ) {
            throw new ProdFeatureException(
                400,
                'SSRF_BLOCKED',
                sprintf('Webhook target host "%s" is blocked by SSRF policy.', $host),
                retryable: false,
            );
        }

        // Reject decimal/hex obfuscated IP literals (e.g. 2130706433 or 0x7f000001)
        if (ctype_digit($host) || str_starts_with($host, '0x')) {
            throw new ProdFeatureException(
                400,
                'SSRF_BLOCKED',
                'Numeric/hex obfuscated IP target hosts are blocked by SSRF policy.',
                retryable: false,
            );
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if ($this->isBlockedIpAddress($host)) {
                throw new ProdFeatureException(
                    400,
                    'SSRF_BLOCKED',
                    sprintf('Private, loopback, or link-local IP "%s" is blocked by SSRF policy.', $host),
                    retryable: false,
                );
            }
        }

        return $trimmed;
    }

    private function isBlockedIpAddress(string $ip): bool
    {
        if (
            $ip === '::1'
            || $ip === '::'
            || str_starts_with($ip, '127.')
            || str_starts_with($ip, '10.')
            || str_starts_with($ip, '192.168.')
            || str_starts_with($ip, '169.254.')
            || str_starts_with($ip, '0.')
            || str_starts_with($ip, '::ffff:')
        ) {
            return true;
        }

        // Explicit RFC1918 172.16.0.0/12 check
        if (preg_match('/^172\.(1[6-9]|2[0-9]|3[0-1])\./', $ip) === 1) {
            return true;
        }

        // Reject any private or reserved IPv4/IPv6 range (covers fc00::/7, fe80::/10, 100.64.0.0/10, etc.)
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }

    /**
     * @param  array<string, mixed>  $validated
     */
    private function resolveInitialStatus(array $validated, bool $degraded): string
    {
        if ($degraded) {
            return 'spooled_degraded';
        }

        $attemptCount = (int) $validated['attempt_count'];
        $maxAttempts = (int) $validated['max_attempts'];
        if ($attemptCount >= $maxAttempts) {
            return 'dead_lettered';
        }

        return 'enqueued';
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function resolveRequestedUpdateStatus(array $payload, string $currentStatus): string
    {
        $raw = $payload['dispatch_status'] ?? $payload['status'] ?? $currentStatus;
        if (! is_string($raw) || ! in_array(trim($raw), self::VALID_STATUSES, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_DISPATCH_STATUS',
                'dispatch_status must be one of: enqueued, dispatched, acknowledged, dead_lettered, spooled_degraded.',
                retryable: false,
            );
        }

        return trim($raw);
    }

    private function assertValidTransition(string $currentStatus, string $requestedStatus): void
    {
        $allowed = self::ALLOWED_TRANSITIONS[$currentStatus] ?? [];
        if (! in_array($requestedStatus, $allowed, true)) {
            throw new ProdFeatureException(
                409,
                'INVALID_STATE_TRANSITION',
                sprintf('Cannot transition workflow outbox record from "%s" to "%s".', $currentStatus, $requestedStatus),
                retryable: false,
            );
        }
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function resolveNextAttemptCount(array $payload, string $requestedStatus, int $previousAttempts): int
    {
        if (isset($payload['attempt_count']) && is_numeric($payload['attempt_count'])) {
            $explicit = (int) $payload['attempt_count'];
            if ($explicit < $previousAttempts) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_RETRY_POLICY',
                    'attempt_count cannot decrease across transitions.',
                    retryable: false,
                );
            }

            return $explicit;
        }

        if ($requestedStatus === 'dispatched') {
            return $previousAttempts + 1;
        }

        return $previousAttempts;
    }

    private function computeNextStatus(
        string $requestedStatus,
        int $attemptCount,
        int $maxAttempts,
        bool $degraded,
    ): string {
        if ($degraded && $requestedStatus !== 'acknowledged' && $requestedStatus !== 'dead_lettered') {
            return 'spooled_degraded';
        }

        if ($requestedStatus !== 'acknowledged' && $attemptCount >= $maxAttempts) {
            return 'dead_lettered';
        }

        return $requestedStatus;
    }

    /**
     * @param  array<string, mixed>  $validated
     * @return array<string, mixed>
     */
    private function buildOutboxResult(
        string $tenantId,
        string $idempotencyKey,
        array $validated,
        string $status,
        int $attemptCount,
        int $maxAttempts,
        int $sequenceVersion,
        bool $degraded,
        string $secret,
    ): array {
        $workflowId = (string) $validated['workflow_id'];
        $eventType = (string) $validated['event_type'];
        $source = (string) $validated['source'];
        $subject = (string) $validated['subject'];
        $targetUrl = (string) $validated['target_url'];

        $sequenceKey = 'seq_' . substr(hash('sha256', $tenantId . '|' . $workflowId . '|' . $idempotencyKey), 0, 16);
        $partitionKey = abs(crc32($tenantId . ':' . $workflowId)) % 16;

        $deliverySignature = $this->computeDeliverySignature(
            tenantId: $tenantId,
            workflowId: $workflowId,
            eventType: $eventType,
            source: $source,
            subject: $subject,
            targetUrl: $targetUrl,
            sequenceKey: $sequenceKey,
            attemptCount: $attemptCount,
            secret: $secret,
        );

        $isDeadLettered = $status === 'dead_lettered';
        $isAcknowledged = $status === 'acknowledged';
        $remainingAttempts = max(0, $maxAttempts - $attemptCount);
        $backoffSeconds = ($isDeadLettered || $isAcknowledged || $attemptCount === 0)
            ? 0
            : min(300, (int) (2 ** max(0, $attemptCount - 1)) * 5);

        return [
            'contract' => [
                'id' => self::CONTRACT_ID,
                'schema' => self::CONTRACT_SCHEMA,
                'validated' => true,
            ],
            'cloudevent_envelope' => [
                'specversion' => '1.0',
                'type' => $eventType,
                'source' => $source,
                'subject' => $subject,
                'workflow_id' => $workflowId,
                'datacontenttype' => $validated['datacontenttype'],
                'data' => $validated['event_data'],
            ],
            'outbox' => [
                'sequence_key' => $sequenceKey,
                'sequence_version' => $sequenceVersion,
                'partition_key' => $partitionKey,
                'dispatch_status' => $status,
                'target_url' => $targetUrl,
                'delivery_signature_hmac_sha256' => $deliverySignature,
                'attempt_count' => $attemptCount,
                'max_attempts' => $maxAttempts,
                'remaining_attempts' => $remainingAttempts,
                'next_retry_backoff_seconds' => $backoffSeconds,
                'dead_lettered' => $isDeadLettered,
                'acknowledged' => $isAcknowledged,
                'spooled_locally' => $degraded || $status === 'spooled_degraded',
                'delivery_mode' => $degraded ? 'local_outbox_spool_fallback' : 'durable_webhook_dispatch',
            ],
            'degraded_fallback_used' => $degraded,
        ];
    }

    private function computeDeliverySignature(
        string $tenantId,
        string $workflowId,
        string $eventType,
        string $source,
        string $subject,
        string $targetUrl,
        string $sequenceKey,
        int $attemptCount,
        string $secret,
    ): string {
        $signingInput = implode('|', [
            self::CONTRACT_SCHEMA,
            $tenantId,
            $workflowId,
            $eventType,
            $source,
            $subject,
            $targetUrl,
            $sequenceKey,
            (string) $attemptCount,
        ]);

        return InvoiseCrypto::hmacSha256($signingInput, $secret);
    }
}
