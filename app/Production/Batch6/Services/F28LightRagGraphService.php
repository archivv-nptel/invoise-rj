<?php

declare(strict_types=1);

namespace App\Production\Batch6\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Repositories\F28LightRagGraphRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F28: R42 LightRAG Multi-Hop Context Enrichment — Production Execution Kernel.
 *
 * Contract: OWN-08 (contracts.rag.graph.http.v1)
 * Implements:
 *  - Incremental entity & weighted edge validation (referential integrity, weight in (0, 1])
 *  - DAG cycle detection via Kahn's topological sort (400 GRAPH_CYCLE_DETECTED)
 *  - Bounded multi-hop hybrid lexical-graph BFS enrichment with attenuated scoring (0.75^hop)
 *  - Deterministic SHA-256 graph_digest and P95 2-hop latency SLA reporting (< 200ms)
 *  - [SES-2] deterministic fallback to 1-hop local lexical matching when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F28LightRagGraphService
{
    public const EVENT_TYPE = 'com.meridian.r20.r42_lightrag_multi_hop_context_enrichment.v1';
    public const SOURCE = '/api/v2/invoise_rj/lightrag-graph';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/r42-lightrag-multi-hop-context-enrichment';
    public const CONTRACT_ID = 'OWN-08';
    public const CONTRACT_VERSION = 'contracts.rag.graph.http.v1';

    private const HOP_ATTENUATION = 0.75;
    private const SLA_TARGET_MS = 200.0;

    public function __construct(
        private readonly F28LightRagGraphRepository $repository,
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
        if ($validated['enforce_dag']) {
            $this->assertAcyclic($validated['entities'], $validated['edges']);
        }

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->enrichContext($validated, $degraded, $startedAt);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f28_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_lexical' : 'enriched';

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
            quotaUnits: max(1, count($validated['entities'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'contract' => self::CONTRACT_ID,
                'status' => $record['status'],
                'graph_digest' => $computed['graph_digest'],
                'effective_max_hops' => $computed['effective_max_hops'],
                'query_latency_ms' => $computed['query_latency_ms'],
                'sla_met' => $computed['sla_met'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'LightRAG graph enrichment record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'LightRAG graph enrichment record not found.', retryable: false);
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = $existing['payload'];
        $merged = array_merge($existingPayload, $payload);
        $validated = $this->validatePayload($merged);
        if ($validated['enforce_dag']) {
            $this->assertAcyclic($validated['entities'], $validated['edges']);
        }

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->enrichContext($validated, $degraded, $startedAt);
        $newStatus = $degraded ? 'degraded_lexical' : 'enriched';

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
                'contract' => self::CONTRACT_ID,
                'status' => $newStatus,
                'version' => $updated['version'],
                'graph_digest' => $computed['graph_digest'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'LightRAG graph enrichment record not found.', retryable: false);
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
     *     query: string,
     *     max_hops: int,
     *     enforce_dag: bool,
     *     entities: array<int, array{id: string, type: string, label: string, text: string}>,
     *     edges: array<int, array{source: string, target: string, relation: string, weight: float}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'INVALID_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $query = trim((string) ($payload['query'] ?? ''));
        if ($query === '' || strlen($query) > 1000) {
            throw new ProdFeatureException(400, 'INVALID_QUERY', 'query must be a non-empty string up to 1000 characters.', retryable: false);
        }

        $maxHops = isset($payload['max_hops']) ? (int) $payload['max_hops'] : 2;
        if ($maxHops < 1 || $maxHops > 3) {
            throw new ProdFeatureException(422, 'INVALID_MAX_HOPS', 'max_hops must be between 1 and 3.', retryable: false);
        }

        $enforceDag = array_key_exists('enforce_dag', $payload) ? (bool) $payload['enforce_dag'] : true;

        $rawEntities = $payload['entities'] ?? null;
        if (! is_array($rawEntities) || $rawEntities === []) {
            throw new ProdFeatureException(400, 'EMPTY_ENTITIES', 'entities must be a non-empty array.', retryable: false);
        }

        /** @var array<int, array{id: string, type: string, label: string, text: string}> $entities */
        $entities = [];
        /** @var array<string, bool> $entityIds */
        $entityIds = [];

        foreach ($rawEntities as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'INVALID_ENTITY', "Entity at index {$idx} must be an object.", retryable: false);
            }
            $id = trim((string) ($item['id'] ?? ''));
            $type = trim((string) ($item['type'] ?? ''));
            $label = trim((string) ($item['label'] ?? ''));
            $text = trim((string) ($item['text'] ?? ''));

            if ($id === '' || $type === '' || $label === '') {
                throw new ProdFeatureException(
                    400,
                    'INVALID_ENTITY',
                    "Entity at index {$idx} requires non-empty id, type, and label.",
                    retryable: false,
                );
            }
            if (isset($entityIds[$id])) {
                throw new ProdFeatureException(400, 'DUPLICATE_ENTITY_ID', "Duplicate entity id '{$id}'.", retryable: false);
            }

            $entityIds[$id] = true;
            $entities[] = [
                'id' => $id,
                'type' => $type,
                'label' => $label,
                'text' => $text,
            ];
        }

        $rawEdges = $payload['edges'] ?? [];
        if (! is_array($rawEdges)) {
            throw new ProdFeatureException(400, 'INVALID_EDGES', 'edges must be an array.', retryable: false);
        }

        /** @var array<int, array{source: string, target: string, relation: string, weight: float}> $edges */
        $edges = [];
        foreach ($rawEdges as $idx => $item) {
            if (! is_array($item)) {
                throw new ProdFeatureException(400, 'INVALID_EDGE', "Edge at index {$idx} must be an object.", retryable: false);
            }
            $source = trim((string) ($item['source'] ?? ''));
            $target = trim((string) ($item['target'] ?? ''));
            $relation = trim((string) ($item['relation'] ?? ''));
            $rawWeight = $item['weight'] ?? null;

            if ($source === '' || $target === '' || $relation === '') {
                throw new ProdFeatureException(
                    400,
                    'INVALID_EDGE',
                    "Edge at index {$idx} requires non-empty source, target, and relation.",
                    retryable: false,
                );
            }
            if (! isset($entityIds[$source]) || ! isset($entityIds[$target])) {
                throw new ProdFeatureException(
                    400,
                    'DANGLING_EDGE',
                    "Edge at index {$idx} references unknown entity ('{$source}' -> '{$target}').",
                    retryable: false,
                );
            }
            if (! is_numeric($rawWeight)) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_EDGE_WEIGHT',
                    "Edge at index {$idx} weight must be a number in (0, 1].",
                    retryable: false,
                );
            }

            $weight = (float) $rawWeight;
            if ($weight <= 0.0 || $weight > 1.0) {
                throw new ProdFeatureException(
                    422,
                    'INVALID_EDGE_WEIGHT',
                    "Edge at index {$idx} weight must be in (0, 1].",
                    retryable: false,
                );
            }

            $edges[] = [
                'source' => $source,
                'target' => $target,
                'relation' => $relation,
                'weight' => round($weight, 6),
            ];
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'query' => $query,
            'max_hops' => $maxHops,
            'enforce_dag' => $enforceDag,
            'entities' => $entities,
            'edges' => $edges,
        ];
    }

    /**
     * Validates that the entity graph is a DAG using Kahn's topological sort.
     *
     * @param  array<int, array{id: string, type: string, label: string, text: string}>  $entities
     * @param  array<int, array{source: string, target: string, relation: string, weight: float}>  $edges
     */
    private function assertAcyclic(array $entities, array $edges): void
    {
        /** @var array<string, int> $inDegree */
        $inDegree = [];
        /** @var array<string, array<int, string>> $adjacency */
        $adjacency = [];

        foreach ($entities as $entity) {
            $id = $entity['id'];
            $inDegree[$id] = 0;
            $adjacency[$id] = [];
        }

        foreach ($edges as $edge) {
            $adjacency[$edge['source']][] = $edge['target'];
            $inDegree[$edge['target']]++;
        }

        /** @var array<int, string> $queue */
        $queue = [];
        foreach ($inDegree as $id => $degree) {
            if ($degree === 0) {
                $queue[] = $id;
            }
        }

        $visited = 0;
        $head = 0;
        while ($head < count($queue)) {
            $node = $queue[$head];
            $head++;
            $visited++;

            foreach ($adjacency[$node] as $neighbor) {
                $inDegree[$neighbor]--;
                if ($inDegree[$neighbor] === 0) {
                    $queue[] = $neighbor;
                }
            }
        }

        if ($visited !== count($entities)) {
            throw new ProdFeatureException(
                400,
                'GRAPH_CYCLE_DETECTED',
                'Cycle detected in graph edges while enforce_dag is enabled.',
                retryable: false,
            );
        }
    }

    /**
     * @param  array{
     *     contract_version: string,
     *     query: string,
     *     max_hops: int,
     *     enforce_dag: bool,
     *     entities: array<int, array{id: string, type: string, label: string, text: string}>,
     *     edges: array<int, array{source: string, target: string, relation: string, weight: float}>
     * }  $validated
     * @return array<string, mixed>
     */
    private function enrichContext(array $validated, bool $degraded, int $startedAt): array
    {
        $effectiveMaxHops = $degraded ? 1 : $validated['max_hops'];
        $queryTokens = $this->tokenize($validated['query']);

        /** @var array<string, array{id: string, type: string, label: string, text: string}> $entityMap */
        $entityMap = [];
        /** @var array<string, float> $lexicalScores */
        $lexicalScores = [];

        foreach ($validated['entities'] as $entity) {
            $id = $entity['id'];
            $entityMap[$id] = $entity;
            $docTokens = $this->tokenize($entity['label'] . ' ' . $entity['text']);
            $lexicalScores[$id] = $this->computeLexicalScore($queryTokens, $docTokens);
        }

        /** @var array<string, array<int, array{target: string, relation: string, weight: float}>> $adjacency */
        $adjacency = [];
        foreach ($entityMap as $id => $_entity) {
            $adjacency[$id] = [];
        }
        foreach ($validated['edges'] as $edge) {
            $adjacency[$edge['source']][] = [
                'target' => $edge['target'],
                'relation' => $edge['relation'],
                'weight' => $edge['weight'],
            ];
        }

        /** @var array<string, array{id: string, type: string, label: string, text: string, hop: int, score: float, lexical_score: float, path: array<int, string>}> $best */
        $best = [];
        /** @var array<int, array{id: string, seed_score: float, hop: int, path: array<int, string>}> $bfsQueue */
        $bfsQueue = [];

        foreach ($lexicalScores as $id => $score) {
            if ($score > 0.0) {
                $entity = $entityMap[$id];
                $best[$id] = [
                    'id' => $entity['id'],
                    'type' => $entity['type'],
                    'label' => $entity['label'],
                    'text' => $entity['text'],
                    'hop' => 0,
                    'score' => round($score, 6),
                    'lexical_score' => round($score, 6),
                    'path' => [$id],
                ];
                if (! $degraded) {
                    $bfsQueue[] = [
                        'id' => $id,
                        'seed_score' => $score,
                        'hop' => 0,
                        'path' => [$id],
                    ];
                }
            }
        }

        $head = 0;
        while (! $degraded && $head < count($bfsQueue)) {
            $current = $bfsQueue[$head];
            $head++;

            $nextHop = $current['hop'] + 1;
            if ($nextHop > $effectiveMaxHops) {
                continue;
            }

            $attenuation = self::HOP_ATTENUATION ** $nextHop;
            foreach ($adjacency[$current['id']] as $edge) {
                $targetId = $edge['target'];
                if (in_array($targetId, $current['path'], true)) {
                    continue;
                }

                $propagatedScore = round($current['seed_score'] * $edge['weight'] * $attenuation, 6);
                $candidatePath = [...$current['path'], $targetId];

                if (! isset($best[$targetId]) || $propagatedScore > $best[$targetId]['score']) {
                    $targetEntity = $entityMap[$targetId];
                    $best[$targetId] = [
                        'id' => $targetEntity['id'],
                        'type' => $targetEntity['type'],
                        'label' => $targetEntity['label'],
                        'text' => $targetEntity['text'],
                        'hop' => $nextHop,
                        'score' => $propagatedScore,
                        'lexical_score' => round($lexicalScores[$targetId], 6),
                        'path' => $candidatePath,
                    ];
                }

                if ($nextHop < $effectiveMaxHops) {
                    $bfsQueue[] = [
                        'id' => $targetId,
                        'seed_score' => $current['seed_score'] * $edge['weight'],
                        'hop' => $nextHop,
                        'path' => $candidatePath,
                    ];
                }
            }
        }

        $enrichedContext = array_values($best);
        usort($enrichedContext, static function (array $a, array $b): int {
            $scoreCmp = $b['score'] <=> $a['score'];
            if ($scoreCmp !== 0) {
                return $scoreCmp;
            }
            $hopCmp = $a['hop'] <=> $b['hop'];
            if ($hopCmp !== 0) {
                return $hopCmp;
            }

            return strcmp($a['id'], $b['id']);
        });

        $digestPayload = [
            'query' => $validated['query'],
            'effective_max_hops' => $effectiveMaxHops,
            'degraded' => $degraded,
            'entities_count' => count($validated['entities']),
            'edges_count' => count($validated['edges']),
            'enriched_context' => $enrichedContext,
        ];
        $graphDigest = hash('sha256', json_encode($digestPayload, JSON_THROW_ON_ERROR));

        $queryLatencyMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_version' => self::CONTRACT_VERSION,
            'status' => $degraded ? 'degraded_lexical' : 'enriched',
            'dag_validated' => $validated['enforce_dag'],
            'effective_max_hops' => $effectiveMaxHops,
            'degraded_fallback_used' => $degraded,
            'entity_count' => count($validated['entities']),
            'edge_count' => count($validated['edges']),
            'enriched_context' => $enrichedContext,
            'graph_digest' => $graphDigest,
            'query_latency_ms' => $queryLatencyMs,
            'sla_target_ms' => self::SLA_TARGET_MS,
            'sla_met' => $queryLatencyMs < self::SLA_TARGET_MS,
        ];
    }

    /**
     * @return array<int, string>
     */
    private function tokenize(string $text): array
    {
        $normalized = strtolower($text);
        $parts = preg_split('/[^a-z0-9]+/', $normalized);
        if ($parts === false) {
            return [];
        }

        /** @var array<string, bool> $unique */
        $unique = [];
        foreach ($parts as $part) {
            if (strlen($part) >= 2) {
                $unique[$part] = true;
            }
        }

        return array_keys($unique);
    }

    /**
     * @param  array<int, string>  $queryTokens
     * @param  array<int, string>  $docTokens
     */
    private function computeLexicalScore(array $queryTokens, array $docTokens): float
    {
        if ($queryTokens === [] || $docTokens === []) {
            return 0.0;
        }

        $docSet = array_fill_keys($docTokens, true);
        $matched = 0;
        foreach ($queryTokens as $token) {
            if (isset($docSet[$token])) {
                $matched++;
            }
        }

        return round($matched / count($queryTokens), 6);
    }
}
