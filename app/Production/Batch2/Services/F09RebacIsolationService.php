<?php

declare(strict_types=1);

namespace App\Production\Batch2\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Repositories\F09RebacIsolationRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F09: R22 Authzed ReBAC & Tenant Isolation — Production Execution Kernel.
 *
 * Implements:
 *  - OWN-19 (contracts.auth.rebac.grpc.v1) strict schema validation
 *  - ReBAC relationship tuple evaluator with direct + transitive group-membership traversal,
 *    bounded depth, Kahn cycle detection (400 on cycle), and strict cross-tenant IDOR rejection (403)
 *  - Adaptive token-bucket rate limiting + sliding-window circuit breaker (5 failures / 30s) per tenant
 *  - [SES-2] Fail-closed degraded fallback: ALWAYS evaluates allowed=false (deny_fail_closed)
 *  - Deterministic transactional outbox replay payload builder (HMAC-SHA256 checksum & monotonic sequence)
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409), and soft-delete
 */
final class F09RebacIsolationService
{
    public const EVENT_TYPE = 'com.meridian.r20.r22_authzed_rebac_tenant_isolation.v1';
    public const SOURCE = '/api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation';
    public const CONTRACT_ID = 'OWN-19';
    public const CONTRACT_SCHEMA = 'contracts.auth.rebac.grpc.v1';

    private const DEFAULT_MAX_DEPTH = 8;
    private const MAX_ALLOWED_DEPTH = 16;
    private const MAX_TUPLES = 500;

    /** @var array<int, string> */
    private const TRANSITIVE_RELATIONS = ['member', 'parent', 'owner', 'admin'];

    public function __construct(
        private readonly F09RebacIsolationRepository $repository,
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
                [
                    'replayed' => true,
                    'status' => $existing['status'],
                    'contract_schema' => self::CONTRACT_SCHEMA,
                ],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validateOwn19Payload($payload, $principal->tenantId);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $evaluation = $this->evaluateRebac($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $recordId = 'f09_' . bin2hex(random_bytes(10));
        $replaySequence = $this->repository->getConsumedQuotaUnits($principal->tenantId) + 1;

        $outboxReplay = $this->buildOutboxReplayPayload(
            tenantId: $principal->tenantId,
            recordId: $recordId,
            replaySequence: $replaySequence,
            validated: $validated,
            evaluation: $evaluation,
            signingSecret: $secret,
        );

        $computed = array_merge($evaluation, [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'outbox_replay' => $outboxReplay,
        ]);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'completed_degraded' : 'completed',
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
                'contract_id' => self::CONTRACT_ID,
                'contract_schema' => self::CONTRACT_SCHEMA,
                'allowed' => $evaluation['allowed'],
                'decision' => $evaluation['decision'],
                'degraded_fallback_used' => $degraded,
                'outbox_replay' => $outboxReplay,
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'ReBAC isolation evaluation record not found.');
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

        $validated = $this->validateOwn19Payload($payload, $principal->tenantId);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $evaluation = $this->evaluateRebac($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $nextVersion = $expectedVersion + 1;

        $outboxReplay = $this->buildOutboxReplayPayload(
            tenantId: $principal->tenantId,
            recordId: $id,
            replaySequence: $nextVersion,
            validated: $validated,
            evaluation: $evaluation,
            signingSecret: $secret,
        );

        $computed = array_merge($evaluation, [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'outbox_replay' => $outboxReplay,
        ]);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'version' => $nextVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );
    }

    public function delete(AuthenticatedPrincipal $principal, string $id): void
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'ReBAC isolation evaluation record not found.');
        }
    }

    public function consumedQuota(AuthenticatedPrincipal $principal): int
    {
        return $this->repository->getConsumedQuotaUnits($principal->tenantId);
    }

    /**
     * Computes deterministic HMAC-SHA256 checksum for a transactional outbox replay payload.
     *
     * @param  array<string, mixed>  $replayCore
     */
    public static function computeOutboxChecksum(array $replayCore, string $signingSecret): string
    {
        return InvoiseCrypto::canonicalPayloadChecksum($replayCore, $signingSecret);
    }

    /**
     * Validates payload against OWN-19 (contracts.auth.rebac.grpc.v1), enforces strict
     * tenant boundary (403 on cross-tenant IDOR tuple), and rejects cyclic tuple graphs (400).
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_schema: string,
     *   subject: string,
     *   relation: string,
     *   object: string,
     *   max_depth: int,
     *   tuples: array<int, array{subject: string, relation: string, object: string, tenant_id: string}>
     * }
     */
    private function validateOwn19Payload(array $payload, string $principalTenantId): array
    {
        $rawSchema = $payload['contract_schema'] ?? self::CONTRACT_SCHEMA;
        if (! is_string($rawSchema) || trim($rawSchema) !== self::CONTRACT_SCHEMA) {
            throw new ProdFeatureException(
                400,
                'CONTRACT_SCHEMA_VIOLATION',
                sprintf('Payload must conform to %s (%s).', self::CONTRACT_ID, self::CONTRACT_SCHEMA),
            );
        }

        $subject = $payload['subject'] ?? null;
        if (! is_string($subject) || preg_match('/^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.:-]+$/', trim($subject)) !== 1) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'subject must be a valid entity reference (type:id).');
        }
        $subject = trim($subject);

        $relation = $payload['relation'] ?? null;
        if (! is_string($relation) || preg_match('/^[a-zA-Z0-9_.-]+$/', trim($relation)) !== 1) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'relation must be a non-empty identifier.');
        }
        $relation = trim($relation);

        $object = $payload['object'] ?? null;
        if (! is_string($object) || preg_match('/^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.:-]+$/', trim($object)) !== 1) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'object must be a valid entity reference (type:id).');
        }
        $object = trim($object);

        $rawMaxDepth = $payload['max_depth'] ?? self::DEFAULT_MAX_DEPTH;
        if (! is_int($rawMaxDepth) || $rawMaxDepth < 1 || $rawMaxDepth > self::MAX_ALLOWED_DEPTH) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                sprintf('max_depth must be an integer between 1 and %d.', self::MAX_ALLOWED_DEPTH),
            );
        }

        $rawTuples = $payload['tuples'] ?? null;
        if (! is_array($rawTuples) || count($rawTuples) > self::MAX_TUPLES) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                sprintf('tuples must be an array with at most %d items.', self::MAX_TUPLES),
            );
        }

        /** @var array<int, array{subject: string, relation: string, object: string, tenant_id: string}> $tuples */
        $tuples = [];
        /** @var array<string, array<int, string>> $adjacency */
        $adjacency = [];

        foreach ($rawTuples as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', "tuples[{$idx}] must be an object.");
            }

            $tSubject = $item['subject'] ?? null;
            $tRelation = $item['relation'] ?? null;
            $tObject = $item['object'] ?? null;
            $tTenantId = $item['tenant_id'] ?? null;

            if (
                ! is_string($tSubject) || preg_match('/^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.:-]+$/', trim($tSubject)) !== 1
                || ! is_string($tRelation) || preg_match('/^[a-zA-Z0-9_.-]+$/', trim($tRelation)) !== 1
                || ! is_string($tObject) || preg_match('/^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.:-]+$/', trim($tObject)) !== 1
                || ! is_string($tTenantId) || trim($tTenantId) === ''
            ) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    "tuples[{$idx}] requires valid subject (type:id), relation, object (type:id), and tenant_id.",
                );
            }

            $tSubject = trim($tSubject);
            $tRelation = trim($tRelation);
            $tObject = trim($tObject);
            $tTenantId = trim($tTenantId);

            // Strict tenant isolation boundary: reject any cross-tenant tuple as IDOR
            if ($tTenantId !== $principalTenantId) {
                throw new ProdFeatureException(
                    403,
                    'CROSS_TENANT_IDOR_REJECTED',
                    'Cross-tenant ReBAC relationship tuple rejected to prevent IDOR boundary escape.',
                    retryable: false,
                    details: [
                        'tuple_index' => $idx,
                        'principal_tenant_id' => $principalTenantId,
                        'tuple_tenant_id' => $tTenantId,
                    ],
                );
            }

            $tuples[] = [
                'subject' => $tSubject,
                'relation' => $tRelation,
                'object' => $tObject,
                'tenant_id' => $tTenantId,
            ];

            if (! array_key_exists($tSubject, $adjacency)) {
                $adjacency[$tSubject] = [];
            }
            if (! in_array($tObject, $adjacency[$tSubject], true)) {
                $adjacency[$tSubject][] = $tObject;
            }
        }

        // Bounded-complexity cycle detection via Kahn's topological sort (400 CYCLIC_GRAPH_REJECTED)
        if ($adjacency !== []) {
            TenantResilienceGuard::validateAcyclicDag($adjacency);
        }

        return [
            'contract_schema' => self::CONTRACT_SCHEMA,
            'subject' => $subject,
            'relation' => $relation,
            'object' => $object,
            'max_depth' => $rawMaxDepth,
            'tuples' => $tuples,
        ];
    }

    /**
     * Evaluates direct and transitive ReBAC permission checks with bounded depth.
     * [SES-2] Fail-closed: when tenant is degraded, ALWAYS returns allowed=false (deny_fail_closed).
     *
     * @param  array{
     *   contract_schema: string,
     *   subject: string,
     *   relation: string,
     *   object: string,
     *   max_depth: int,
     *   tuples: array<int, array{subject: string, relation: string, object: string, tenant_id: string}>
     * }  $validated
     * @return array{
     *   subject: string,
     *   relation: string,
     *   object: string,
     *   allowed: bool,
     *   decision: string,
     *   traversal_depth: int,
     *   max_depth: int,
     *   depth_limit_exceeded: bool,
     *   matched_path: array<int, string>,
     *   evaluated_tuples_count: int,
     *   execution_mode: string,
     *   degraded_fallback_used: bool
     * }
     */
    private function evaluateRebac(array $validated, string $principalTenantId, bool $degraded): array
    {
        if ($degraded) {
            return [
                'subject' => $validated['subject'],
                'relation' => $validated['relation'],
                'object' => $validated['object'],
                'allowed' => false,
                'decision' => 'deny_fail_closed',
                'traversal_depth' => 0,
                'max_depth' => $validated['max_depth'],
                'depth_limit_exceeded' => false,
                'matched_path' => [],
                'evaluated_tuples_count' => count($validated['tuples']),
                'execution_mode' => 'fail_closed_degraded_fallback',
                'degraded_fallback_used' => true,
            ];
        }

        /** @var array<string, array<int, array{subject: string, relation: string, object: string, tenant_id: string}>> $bySubject */
        $bySubject = [];
        foreach ($validated['tuples'] as $tuple) {
            if ($tuple['tenant_id'] !== $principalTenantId) {
                continue;
            }
            $bySubject[$tuple['subject']][] = $tuple;
        }

        /** @var array<int, array{node: string, depth: int, path: array<int, string>}> $queue */
        $queue = [
            ['node' => $validated['subject'], 'depth' => 0, 'path' => [$validated['subject']]],
        ];
        /** @var array<string, bool> $visited */
        $visited = [$validated['subject'] => true];

        $maxReachedDepth = 0;
        $depthLimitExceeded = false;

        while ($queue !== []) {
            $current = array_shift($queue);
            $node = $current['node'];
            $depth = $current['depth'];
            $path = $current['path'];

            if ($depth > $maxReachedDepth) {
                $maxReachedDepth = $depth;
            }

            foreach ($bySubject[$node] ?? [] as $tuple) {
                if ($tuple['relation'] === $validated['relation'] && $tuple['object'] === $validated['object']) {
                    return [
                        'subject' => $validated['subject'],
                        'relation' => $validated['relation'],
                        'object' => $validated['object'],
                        'allowed' => true,
                        'decision' => 'allow',
                        'traversal_depth' => $depth,
                        'max_depth' => $validated['max_depth'],
                        'depth_limit_exceeded' => false,
                        'matched_path' => array_merge($path, [$tuple['relation'] . '->' . $tuple['object']]),
                        'evaluated_tuples_count' => count($validated['tuples']),
                        'execution_mode' => 'authzed_rebac_kernel_v1',
                        'degraded_fallback_used' => false,
                    ];
                }

                if (in_array($tuple['relation'], self::TRANSITIVE_RELATIONS, true)) {
                    $nextNode = $tuple['object'];
                    if ($depth >= $validated['max_depth']) {
                        $depthLimitExceeded = true;
                        continue;
                    }
                    if (! isset($visited[$nextNode])) {
                        $visited[$nextNode] = true;
                        $queue[] = [
                            'node' => $nextNode,
                            'depth' => $depth + 1,
                            'path' => array_merge($path, [$tuple['relation'] . '->' . $nextNode]),
                        ];
                    }
                }
            }
        }

        return [
            'subject' => $validated['subject'],
            'relation' => $validated['relation'],
            'object' => $validated['object'],
            'allowed' => false,
            'decision' => 'deny',
            'traversal_depth' => $maxReachedDepth,
            'max_depth' => $validated['max_depth'],
            'depth_limit_exceeded' => $depthLimitExceeded,
            'matched_path' => [],
            'evaluated_tuples_count' => count($validated['tuples']),
            'execution_mode' => 'authzed_rebac_kernel_v1',
            'degraded_fallback_used' => false,
        ];
    }

    /**
     * Builds a deterministic transactional outbox replay payload with HMAC-SHA256 checksum.
     *
     * @param  array{
     *   contract_schema: string,
     *   subject: string,
     *   relation: string,
     *   object: string,
     *   max_depth: int,
     *   tuples: array<int, array{subject: string, relation: string, object: string, tenant_id: string}>
     * }  $validated
     * @param  array{
     *   subject: string,
     *   relation: string,
     *   object: string,
     *   allowed: bool,
     *   decision: string,
     *   traversal_depth: int,
     *   max_depth: int,
     *   depth_limit_exceeded: bool,
     *   matched_path: array<int, string>,
     *   evaluated_tuples_count: int,
     *   execution_mode: string,
     *   degraded_fallback_used: bool
     * }  $evaluation
     * @return array{
     *   outbox_id: string,
     *   contract_id: string,
     *   contract_schema: string,
     *   event_type: string,
     *   tenant_id: string,
     *   record_id: string,
     *   replay_sequence: int,
     *   subject: string,
     *   relation: string,
     *   object: string,
     *   allowed: bool,
     *   decision: string,
     *   degraded_fallback_used: bool,
     *   outbox_checksum: string
     * }
     */
    private function buildOutboxReplayPayload(
        string $tenantId,
        string $recordId,
        int $replaySequence,
        array $validated,
        array $evaluation,
        string $signingSecret,
    ): array {
        $replayCore = [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'event_type' => self::EVENT_TYPE,
            'tenant_id' => $tenantId,
            'record_id' => $recordId,
            'replay_sequence' => $replaySequence,
            'subject' => $validated['subject'],
            'relation' => $validated['relation'],
            'object' => $validated['object'],
            'allowed' => $evaluation['allowed'],
            'decision' => $evaluation['decision'],
            'degraded_fallback_used' => $evaluation['degraded_fallback_used'],
        ];

        $outboxChecksum = self::computeOutboxChecksum($replayCore, $signingSecret);

        return array_merge(
            ['outbox_id' => 'obx_' . substr($outboxChecksum, 0, 20)],
            $replayCore,
            ['outbox_checksum' => $outboxChecksum],
        );
    }
}
