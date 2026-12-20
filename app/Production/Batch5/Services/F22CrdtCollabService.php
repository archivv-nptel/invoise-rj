<?php

declare(strict_types=1);

namespace App\Production\Batch5\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Repositories\F22CrdtCollabRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F22: R11 CRDT Multiplayer Co-Editing & Presence — Production Execution Kernel.
 *
 * Contract: contracts.collab.yjs.ws.v1 (OWN-06)
 * Implements:
 *  - Commutative and idempotent Yjs-compatible CRDT state-vector delta merge
 *  - LWW-Element-Set conflict resolution (higher clock wins; lexicographically higher peer_id tie-breaker)
 *  - Deterministic SHA-256 state_digest convergence regardless of delta arrival order
 *  - Vector clock merge (max per peer) and concurrent presence registry (25+ active editors)
 *  - Propagation latency measurement against < 40ms P95 SLA
 *  - [SES-2] deterministic local_crdt_outbox fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F22CrdtCollabService
{
    public const EVENT_TYPE = 'com.meridian.r20.r11_crdt_multiplayer_co_editing_presence.v1';
    public const SOURCE = '/api/v2/invoise_rj/r11-crdt-multiplayer-co-editing-presence';
    public const CONTRACT_VERSION = 'contracts.collab.yjs.ws.v1';
    public const SLA_PROPAGATION_P95_MS = 40.0;

    public function __construct(
        private readonly F22CrdtCollabRepository $repository,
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
        $computed = $this->mergeCrdtState($validated, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f22_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'local_crdt_outbox' : 'converged',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['deltas'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'document_id' => $validated['document_id'],
                'state_digest' => $computed['state_digest'],
                'active_editors' => $computed['presence']['active_editors'],
                'propagation_latency_ms' => $computed['sla']['propagation_latency_ms'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'CRDT collaboration snapshot not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'CRDT collaboration snapshot not found.', retryable: false);
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $merged = array_merge($existingPayload, $payload);
        $validated = $this->validatePayload($merged);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->mergeCrdtState($validated, $degraded);

        $requestedStatus = $payload['status'] ?? null;
        $newStatus = is_string($requestedStatus) && in_array($requestedStatus, ['converged', 'compacted', 'local_crdt_outbox'], true)
            ? $requestedStatus
            : ($degraded ? 'local_crdt_outbox' : 'converged');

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
                'version' => $updated['version'],
                'state_digest' => $computed['state_digest'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'CRDT collaboration snapshot not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *     contract_version: string,
     *     document_id: string,
     *     base_vector_clock: array<string, int>,
     *     deltas: list<array{peer_id: string, clock: int, field: string, value: mixed}>,
     *     presence: list<array{peer_id: string, cursor_line: int, active: bool}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'INVALID_CONTRACT_VERSION', 'contract_version must be contracts.collab.yjs.ws.v1.', retryable: false);
        }

        $documentId = trim((string) ($payload['document_id'] ?? ''));
        if ($documentId === '' || strlen($documentId) > 160) {
            throw new ProdFeatureException(400, 'INVALID_DOCUMENT_ID', 'document_id must be 1..160 characters.', retryable: false);
        }

        $rawClock = $payload['base_vector_clock'] ?? [];
        if (! is_array($rawClock)) {
            throw new ProdFeatureException(400, 'INVALID_VECTOR_CLOCK', 'base_vector_clock must be a peer_id => clock map.', retryable: false);
        }

        /** @var array<string, int> $baseVectorClock */
        $baseVectorClock = [];
        foreach ($rawClock as $peer => $clock) {
            $peerId = trim((string) $peer);
            if ($peerId === '' || ! is_numeric($clock) || (int) $clock < 0 || (string) (int) $clock !== (string) $clock) {
                throw new ProdFeatureException(422, 'INVALID_VECTOR_CLOCK', 'base_vector_clock entries must map non-empty peer_id to integer >= 0.', retryable: false);
            }
            $baseVectorClock[$peerId] = (int) $clock;
        }
        ksort($baseVectorClock);

        $rawDeltas = $payload['deltas'] ?? [];
        if (! is_array($rawDeltas) || $rawDeltas === []) {
            throw new ProdFeatureException(400, 'EMPTY_DELTAS', 'deltas must be a non-empty list.', retryable: false);
        }

        /** @var list<array{peer_id: string, clock: int, field: string, value: mixed}> $deltas */
        $deltas = [];
        foreach ($rawDeltas as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'INVALID_DELTA_ITEM', "Delta item at index {$idx} must be an object.", retryable: false);
            }

            $peerId = trim((string) ($item['peer_id'] ?? ''));
            $field = trim((string) ($item['field'] ?? ''));
            $rawDeltaClock = $item['clock'] ?? null;

            if (
                $peerId === ''
                || $field === ''
                || ! array_key_exists('value', $item)
                || ! is_numeric($rawDeltaClock)
                || (int) $rawDeltaClock < 0
                || (string) (int) $rawDeltaClock !== (string) $rawDeltaClock
            ) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_DELTA_ITEM',
                    "Delta item at index {$idx} requires peer_id, field, value, and integer clock >= 0.",
                    retryable: false,
                );
            }

            $deltas[] = [
                'peer_id' => $peerId,
                'clock' => (int) $rawDeltaClock,
                'field' => $field,
                'value' => $item['value'],
            ];
        }

        $rawPresence = $payload['presence'] ?? [];
        if (! is_array($rawPresence)) {
            throw new ProdFeatureException(400, 'INVALID_PRESENCE', 'presence must be a list of peer cursor objects.', retryable: false);
        }

        /** @var list<array{peer_id: string, cursor_line: int, active: bool}> $presence */
        $presence = [];
        foreach ($rawPresence as $idx => $entry) {
            if (! is_array($entry)) {
                throw new ProdFeatureException(400, 'INVALID_PRESENCE_ITEM', "Presence item at index {$idx} must be an object.", retryable: false);
            }

            $peerId = trim((string) ($entry['peer_id'] ?? ''));
            $rawCursorLine = $entry['cursor_line'] ?? null;
            $rawActive = $entry['active'] ?? true;

            if (
                $peerId === ''
                || ! is_numeric($rawCursorLine)
                || (int) $rawCursorLine < 0
                || ! is_bool($rawActive)
            ) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_PRESENCE_ITEM',
                    "Presence item at index {$idx} requires peer_id, cursor_line >= 0, and boolean active.",
                    retryable: false,
                );
            }

            $presence[] = [
                'peer_id' => $peerId,
                'cursor_line' => (int) $rawCursorLine,
                'active' => $rawActive,
            ];
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'document_id' => $documentId,
            'base_vector_clock' => $baseVectorClock,
            'deltas' => $deltas,
            'presence' => $presence,
        ];
    }

    /**
     * Commutative, idempotent LWW-Element-Set CRDT merge.
     *
     * @param  array{
     *     contract_version: string,
     *     document_id: string,
     *     base_vector_clock: array<string, int>,
     *     deltas: list<array{peer_id: string, clock: int, field: string, value: mixed}>,
     *     presence: list<array{peer_id: string, cursor_line: int, active: bool}>
     * }  $validated
     * @return array{
     *     document_id: string,
     *     contract_version: string,
     *     merged_state: array<string, mixed>,
     *     lww_registers: array<string, array{clock: int, peer_id: string}>,
     *     merged_vector_clock: array<string, int>,
     *     state_digest: string,
     *     delta_stats: array{received_deltas: int, unique_deltas: int, fields_converged: int, tie_breakers_resolved: int},
     *     presence: array{active_editors: int, total_registered: int, peers: array<string, array{peer_id: string, cursor_line: int, active: bool}>},
     *     sla: array{propagation_latency_ms: float, p95_target_ms: float, meets_sla: bool},
     *     degraded_fallback_used: bool,
     *     fallback_mode: string
     * }
     */
    private function mergeCrdtState(array $validated, bool $degraded): array
    {
        $mergeStart = hrtime(true);

        /** @var array<string, int> $vectorClock */
        $vectorClock = $validated['base_vector_clock'];

        /** @var array<string, array{clock: int, peer_id: string, value: mixed, encoded_value: string}> $registers */
        $registers = [];

        /** @var array<string, true> $seenDeltaSignatures */
        $seenDeltaSignatures = [];
        $tieBreakersResolved = 0;

        foreach ($validated['deltas'] as $delta) {
            $peerId = $delta['peer_id'];
            $clock = $delta['clock'];
            $field = $delta['field'];
            $value = $delta['value'];
            $encodedValue = json_encode($value, JSON_THROW_ON_ERROR);

            $deltaSig = $field . "\0" . $peerId . "\0" . $clock . "\0" . $encodedValue;
            if (isset($seenDeltaSignatures[$deltaSig])) {
                continue;
            }
            $seenDeltaSignatures[$deltaSig] = true;

            $vectorClock[$peerId] = max($vectorClock[$peerId] ?? 0, $clock);

            if (! isset($registers[$field])) {
                $registers[$field] = [
                    'clock' => $clock,
                    'peer_id' => $peerId,
                    'value' => $value,
                    'encoded_value' => $encodedValue,
                ];
                continue;
            }

            $current = $registers[$field];
            if ($clock > $current['clock']) {
                $registers[$field] = [
                    'clock' => $clock,
                    'peer_id' => $peerId,
                    'value' => $value,
                    'encoded_value' => $encodedValue,
                ];
            } elseif ($clock === $current['clock']) {
                $peerCmp = strcmp($peerId, $current['peer_id']);
                if ($peerCmp !== 0) {
                    $tieBreakersResolved++;
                    if ($peerCmp > 0) {
                        $registers[$field] = [
                            'clock' => $clock,
                            'peer_id' => $peerId,
                            'value' => $value,
                            'encoded_value' => $encodedValue,
                        ];
                    }
                } elseif (strcmp($encodedValue, $current['encoded_value']) > 0) {
                    $tieBreakersResolved++;
                    $registers[$field] = [
                        'clock' => $clock,
                        'peer_id' => $peerId,
                        'value' => $value,
                        'encoded_value' => $encodedValue,
                    ];
                }
            }
        }

        ksort($vectorClock);
        ksort($registers);

        /** @var array<string, mixed> $mergedState */
        $mergedState = [];
        /** @var array<string, array{clock: int, peer_id: string}> $lwwRegisters */
        $lwwRegisters = [];
        foreach ($registers as $field => $reg) {
            $mergedState[$field] = $reg['value'];
            $lwwRegisters[$field] = [
                'clock' => $reg['clock'],
                'peer_id' => $reg['peer_id'],
            ];
        }

        /** @var array<string, array{peer_id: string, cursor_line: int, active: bool}> $presencePeers */
        $presencePeers = [];
        foreach ($validated['presence'] as $entry) {
            $presencePeers[$entry['peer_id']] = $entry;
        }
        ksort($presencePeers);

        $activeEditors = 0;
        foreach ($presencePeers as $peerEntry) {
            if ($peerEntry['active']) {
                $activeEditors++;
            }
        }

        $stateDigest = hash(
            'sha256',
            json_encode([
                'document_id' => $validated['document_id'],
                'merged_state' => $mergedState,
                'merged_vector_clock' => $vectorClock,
            ], JSON_THROW_ON_ERROR),
        );

        $propagationLatencyMs = round((hrtime(true) - $mergeStart) / 1_000_000, 3);

        return [
            'document_id' => $validated['document_id'],
            'contract_version' => self::CONTRACT_VERSION,
            'merged_state' => $mergedState,
            'lww_registers' => $lwwRegisters,
            'merged_vector_clock' => $vectorClock,
            'state_digest' => $stateDigest,
            'delta_stats' => [
                'received_deltas' => count($validated['deltas']),
                'unique_deltas' => count($seenDeltaSignatures),
                'fields_converged' => count($mergedState),
                'tie_breakers_resolved' => $tieBreakersResolved,
            ],
            'presence' => [
                'active_editors' => $activeEditors,
                'total_registered' => count($presencePeers),
                'peers' => $presencePeers,
            ],
            'sla' => [
                'propagation_latency_ms' => $propagationLatencyMs,
                'p95_target_ms' => self::SLA_PROPAGATION_P95_MS,
                'meets_sla' => $propagationLatencyMs < self::SLA_PROPAGATION_P95_MS,
            ],
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'local_crdt_outbox' : 'yjs_ws_realtime',
        ];
    }
}
