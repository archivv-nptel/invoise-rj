<?php

declare(strict_types=1);

namespace App\Production\Batch3\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Repositories\F14HybridSearchRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F14: R24 Hybrid Lexical-Vector Search Adapter — Production Execution Kernel.
 *
 * Implements:
 *  - OWN-07 (contracts.search.hybrid.http.v1) strict schema validation
 *  - Strict tenant pre-filtering on documents BEFORE scoring (zero cross-tenant leakage)
 *  - Real BM25 lexical scoring engine (k1 = 1.5, b = 0.75, IDF = log((N - df + 0.5) / (df + 0.5) + 1))
 *  - Real quantized 8-bit int8 [-127, 127] ANN cosine similarity scorer with 400 dimension-mismatch guard
 *  - Reciprocal Rank Fusion (RRF: 1 / (60 + rank)) + deterministic top-K + sync checkpoint cursor
 *  - [SES-2] deterministic fallback (bm25_lexical_fallback) when tenant is degraded
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409), & immutable quota ledger
 */
final class F14HybridSearchService
{
    public const EVENT_TYPE = 'com.meridian.r20.r24_hybrid_lexical_vector_search_adapter.v1';
    public const SOURCE = '/api/v2/invoise_rj/r24-hybrid-lexical-vector-search-adapter';
    public const CONTRACT_ID = 'contracts.search.hybrid.http.v1';
    public const BM25_K1 = 1.5;
    public const BM25_B = 0.75;
    public const RRF_K = 60;
    public const INT8_MAX = 127;

    public function __construct(
        private readonly F14HybridSearchRepository $repository,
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
        $computed = $this->executeHybridSearch($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'contract' => self::CONTRACT_ID,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f14_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'completed_degraded' : 'synced',
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, (int) $computed['indexed_doc_count']),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'contract' => self::CONTRACT_ID,
                'status' => $record['status'],
                'strategy' => $computed['strategy'],
                'checkpoint_cursor' => $computed['checkpoint_cursor'],
                'indexed_doc_count' => $computed['indexed_doc_count'],
                'hit_count' => count($computed['hits']),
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
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Hybrid search checkpoint record not found.', retryable: false);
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

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: true);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Hybrid search checkpoint record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->executeHybridSearch($validated, $principal->tenantId, $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'contract' => self::CONTRACT_ID,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'updated_degraded' : 'synced',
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
                'status' => $updated['status'],
                'version' => $updated['version'],
                'checkpoint_cursor' => $computed['checkpoint_cursor'],
                'indexed_doc_count' => $computed['indexed_doc_count'],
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
            throw new ProdFeatureException(404, 'NOT_FOUND', 'Hybrid search checkpoint record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_units_preserved' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Validates OWN-07 (contracts.search.hybrid.http.v1) request schema.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *     contract: string,
     *     query: string,
     *     query_embedding: array<int, float>,
     *     top_k: int,
     *     sync_cursor: string,
     *     documents: array<int, array{doc_id: string, tenant_id: string, text: string, embedding: array<int, float>}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        if (array_key_exists('contract', $payload)) {
            if (! is_string($payload['contract']) || trim($payload['contract']) !== self::CONTRACT_ID) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_CONTRACT',
                    'contract must equal ' . self::CONTRACT_ID . '.',
                    retryable: false,
                );
            }
        }

        $query = isset($payload['query']) && is_string($payload['query']) ? trim($payload['query']) : '';
        if ($query === '' || strlen($query) > 512) {
            throw new ProdFeatureException(400, 'INVALID_QUERY', 'query is required (1..512 chars).', retryable: false);
        }

        $queryEmbedding = $this->validateEmbedding($payload['query_embedding'] ?? null, 'query_embedding');

        $topKRaw = $payload['top_k'] ?? 10;
        if (! is_numeric($topKRaw) || (int) $topKRaw < 1 || (int) $topKRaw > 100) {
            throw new ProdFeatureException(400, 'INVALID_TOP_K', 'top_k must be an integer between 1 and 100.', retryable: false);
        }
        $topK = (int) $topKRaw;

        $syncCursor = '';
        if (array_key_exists('sync_cursor', $payload) && $payload['sync_cursor'] !== null) {
            if (! is_string($payload['sync_cursor']) || strlen(trim($payload['sync_cursor'])) > 128) {
                throw new ProdFeatureException(400, 'INVALID_SYNC_CURSOR', 'sync_cursor must be a string up to 128 chars.', retryable: false);
            }
            $syncCursor = trim($payload['sync_cursor']);
        }

        $rawDocuments = $payload['documents'] ?? null;
        if (! is_array($rawDocuments) || count($rawDocuments) === 0 || count($rawDocuments) > 500) {
            throw new ProdFeatureException(400, 'INVALID_DOCUMENTS', 'documents must contain 1..500 document objects.', retryable: false);
        }

        $documents = [];
        foreach ($rawDocuments as $idx => $doc) {
            if (! is_array($doc)) {
                throw new ProdFeatureException(400, 'INVALID_DOCUMENT', "Document at index {$idx} must be an object.", retryable: false);
            }

            $docId = isset($doc['doc_id']) && is_string($doc['doc_id']) ? trim($doc['doc_id']) : '';
            $docTenantId = isset($doc['tenant_id']) && is_string($doc['tenant_id']) ? trim($doc['tenant_id']) : '';
            $text = isset($doc['text']) && is_string($doc['text']) ? trim($doc['text']) : '';

            if ($docId === '' || strlen($docId) > 128) {
                throw new ProdFeatureException(400, 'INVALID_DOCUMENT', "Document at index {$idx} requires doc_id (1..128 chars).", retryable: false);
            }
            if ($docTenantId === '' || strlen($docTenantId) > 64) {
                throw new ProdFeatureException(400, 'INVALID_DOCUMENT', "Document at index {$idx} requires tenant_id (1..64 chars).", retryable: false);
            }
            if ($text === '' || strlen($text) > 16384) {
                throw new ProdFeatureException(400, 'INVALID_DOCUMENT', "Document at index {$idx} requires text (1..16384 chars).", retryable: false);
            }

            $embedding = $this->validateEmbedding($doc['embedding'] ?? null, "documents[{$idx}].embedding");

            $documents[] = [
                'doc_id' => $docId,
                'tenant_id' => $docTenantId,
                'text' => $text,
                'embedding' => $embedding,
            ];
        }

        return [
            'contract' => self::CONTRACT_ID,
            'query' => $query,
            'query_embedding' => $queryEmbedding,
            'top_k' => $topK,
            'sync_cursor' => $syncCursor,
            'documents' => $documents,
        ];
    }

    /**
     * @return array<int, float>
     */
    private function validateEmbedding(mixed $raw, string $fieldName): array
    {
        if (! is_array($raw) || count($raw) === 0 || count($raw) > 2048) {
            throw new ProdFeatureException(400, 'INVALID_EMBEDDING', "{$fieldName} must be a non-empty float vector (1..2048 dims).", retryable: false);
        }

        $vector = [];
        foreach ($raw as $val) {
            if (! is_int($val) && ! is_float($val) && ! (is_string($val) && is_numeric($val))) {
                throw new ProdFeatureException(400, 'INVALID_EMBEDDING', "{$fieldName} must contain only finite numbers.", retryable: false);
            }
            $f = (float) $val;
            if (! is_finite($f)) {
                throw new ProdFeatureException(400, 'INVALID_EMBEDDING', "{$fieldName} must contain only finite numbers.", retryable: false);
            }
            $vector[] = $f;
        }

        return $vector;
    }

    /**
     * Runs strict tenant pre-filtering, BM25 lexical scoring, optional 8-bit int8 ANN cosine similarity,
     * Reciprocal Rank Fusion (1 / (60 + rank)), and deterministic sync checkpoint cursor generation.
     *
     * @param  array{
     *     contract: string,
     *     query: string,
     *     query_embedding: array<int, float>,
     *     top_k: int,
     *     sync_cursor: string,
     *     documents: array<int, array{doc_id: string, tenant_id: string, text: string, embedding: array<int, float>}>
     * }  $validated
     * @return array{
     *     contract: string,
     *     strategy: string,
     *     degraded_fallback_used: bool,
     *     rrf_k: int,
     *     vector_quantization_bits: ?int,
     *     indexed_doc_count: int,
     *     cross_tenant_excluded_count: int,
     *     checkpoint_cursor: string,
     *     hits: array<int, array{
     *         doc_id: string,
     *         rrf_score: float,
     *         bm25_score: float,
     *         lexical_rank: int,
     *         ann_cosine_score: ?float,
     *         vector_rank: ?int
     *     }>
     * }
     */
    private function executeHybridSearch(array $validated, string $tenantId, bool $degraded): array
    {
        // 1. Strict tenant pre-filtering BEFORE any lexical or vector scoring
        /** @var array<int, array{doc_id: string, tenant_id: string, text: string, embedding: array<int, float>}> $tenantDocs */
        $tenantDocs = [];
        $excludedCount = 0;
        foreach ($validated['documents'] as $doc) {
            if ($doc['tenant_id'] === $tenantId) {
                $tenantDocs[] = $doc;
            } else {
                $excludedCount++;
            }
        }

        $indexedCount = count($tenantDocs);
        $sortedDocIds = array_map(static fn (array $d): string => $d['doc_id'], $tenantDocs);
        sort($sortedDocIds, SORT_STRING);
        $checkpointCursor = 'chk_' . substr(
            hash('sha256', $tenantId . '|' . $validated['sync_cursor'] . '|' . implode(',', $sortedDocIds)),
            0,
            24,
        );

        if ($indexedCount === 0) {
            return [
                'contract' => self::CONTRACT_ID,
                'strategy' => $degraded ? 'bm25_lexical_fallback' : 'hybrid_bm25_int8_ann_rrf',
                'degraded_fallback_used' => $degraded,
                'rrf_k' => self::RRF_K,
                'vector_quantization_bits' => $degraded ? null : 8,
                'indexed_doc_count' => 0,
                'cross_tenant_excluded_count' => $excludedCount,
                'checkpoint_cursor' => $checkpointCursor,
                'hits' => [],
            ];
        }

        // 2. Real BM25 lexical scoring (k1 = 1.5, b = 0.75)
        $bm25Scores = $this->scoreBm25($validated['query'], $tenantDocs);
        $lexicalRanks = $this->assignDeterministicRanks($bm25Scores);

        // 3. Real quantized 8-bit int8 ANN cosine similarity (skipped under [SES-2] degraded fallback)
        /** @var array<string, float> $annScores */
        $annScores = [];
        /** @var array<string, int> $vectorRanks */
        $vectorRanks = [];

        if (! $degraded) {
            $annScores = $this->scoreQuantizedAnn($validated['query_embedding'], $tenantDocs);
            $vectorRanks = $this->assignDeterministicRanks($annScores);
        }

        // 4. Reciprocal Rank Fusion (1 / (60 + rank))
        /** @var array<int, array{doc_id: string, rrf_score: float, bm25_score: float, lexical_rank: int, ann_cosine_score: ?float, vector_rank: ?int}> $fused */
        $fused = [];
        foreach ($tenantDocs as $doc) {
            $docId = $doc['doc_id'];
            $lexRank = $lexicalRanks[$docId];
            $bm25 = $bm25Scores[$docId];

            if (! $degraded) {
                $vecRank = $vectorRanks[$docId];
                $annCosine = $annScores[$docId];
                $rrf = (1.0 / (self::RRF_K + $lexRank)) + (1.0 / (self::RRF_K + $vecRank));
            } else {
                $vecRank = null;
                $annCosine = null;
                $rrf = 1.0 / (self::RRF_K + $lexRank);
            }

            $fused[] = [
                'doc_id' => $docId,
                'rrf_score' => round($rrf, 6),
                'bm25_score' => round($bm25, 6),
                'lexical_rank' => $lexRank,
                'ann_cosine_score' => $annCosine !== null ? round($annCosine, 6) : null,
                'vector_rank' => $vecRank,
            ];
        }

        usort($fused, static function (array $a, array $b): int {
            $cmp = $b['rrf_score'] <=> $a['rrf_score'];
            if ($cmp !== 0) {
                return $cmp;
            }
            $bm25Cmp = $b['bm25_score'] <=> $a['bm25_score'];
            if ($bm25Cmp !== 0) {
                return $bm25Cmp;
            }

            return strcmp($a['doc_id'], $b['doc_id']);
        });

        $topHits = array_slice($fused, 0, $validated['top_k']);

        return [
            'contract' => self::CONTRACT_ID,
            'strategy' => $degraded ? 'bm25_lexical_fallback' : 'hybrid_bm25_int8_ann_rrf',
            'degraded_fallback_used' => $degraded,
            'rrf_k' => self::RRF_K,
            'vector_quantization_bits' => $degraded ? null : 8,
            'indexed_doc_count' => $indexedCount,
            'cross_tenant_excluded_count' => $excludedCount,
            'checkpoint_cursor' => $checkpointCursor,
            'hits' => $topHits,
        ];
    }

    /**
     * Computes BM25 lexical scores using IDF = log((N - df + 0.5) / (df + 0.5) + 1), k1 = 1.5, b = 0.75.
     *
     * @param  array<int, array{doc_id: string, tenant_id: string, text: string, embedding: array<int, float>}>  $docs
     * @return array<string, float>
     */
    private function scoreBm25(string $query, array $docs): array
    {
        $n = count($docs);
        $queryTokens = array_values(array_unique($this->tokenize($query)));

        /** @var array<string, array<string, int>> $termFreqs */
        $termFreqs = [];
        /** @var array<string, int> $docLengths */
        $docLengths = [];
        /** @var array<string, int> $docFreq */
        $docFreq = [];
        $totalLength = 0;

        foreach ($docs as $doc) {
            $docId = $doc['doc_id'];
            $tokens = $this->tokenize($doc['text']);
            $docLengths[$docId] = count($tokens);
            $totalLength += $docLengths[$docId];

            /** @var array<string, int> $tf */
            $tf = [];
            foreach ($tokens as $tok) {
                $tf[$tok] = ($tf[$tok] ?? 0) + 1;
            }
            $termFreqs[$docId] = $tf;

            foreach (array_keys($tf) as $uniqueTok) {
                $docFreq[$uniqueTok] = ($docFreq[$uniqueTok] ?? 0) + 1;
            }
        }

        $avgdl = $n > 0 ? ($totalLength / (float) $n) : 0.0;
        /** @var array<string, float> $scores */
        $scores = [];

        foreach ($docs as $doc) {
            $docId = $doc['doc_id'];
            $score = 0.0;
            $dl = (float) $docLengths[$docId];

            if ($avgdl > 0.0) {
                foreach ($queryTokens as $term) {
                    $f = (float) ($termFreqs[$docId][$term] ?? 0);
                    if ($f <= 0.0) {
                        continue;
                    }
                    $df = (float) ($docFreq[$term] ?? 0);
                    $idf = log((($n - $df + 0.5) / ($df + 0.5)) + 1.0);
                    $numerator = $f * (self::BM25_K1 + 1.0);
                    $denominator = $f + self::BM25_K1 * (1.0 - self::BM25_B + self::BM25_B * ($dl / $avgdl));
                    $score += $idf * ($numerator / $denominator);
                }
            }

            $scores[$docId] = $score;
        }

        return $scores;
    }

    /**
     * Quantizes query & document embeddings to int8 [-127, 127] and computes cosine similarity.
     * Rejects any dimension mismatch with HTTP 400.
     *
     * @param  array<int, float>  $queryEmbedding
     * @param  array<int, array{doc_id: string, tenant_id: string, text: string, embedding: array<int, float>}>  $docs
     * @return array<string, float>
     */
    private function scoreQuantizedAnn(array $queryEmbedding, array $docs): array
    {
        $expectedDim = count($queryEmbedding);
        $qInt8 = $this->quantizeInt8($queryEmbedding);

        /** @var array<string, float> $scores */
        $scores = [];
        foreach ($docs as $doc) {
            if (count($doc['embedding']) !== $expectedDim) {
                throw new ProdFeatureException(
                    400,
                    'EMBEDDING_DIMENSION_MISMATCH',
                    sprintf(
                        'Embedding dimension mismatch for document %s: expected %d, got %d.',
                        $doc['doc_id'],
                        $expectedDim,
                        count($doc['embedding']),
                    ),
                    retryable: false,
                );
            }

            $dInt8 = $this->quantizeInt8($doc['embedding']);
            $scores[$doc['doc_id']] = $this->cosineSimilarityInt8($qInt8, $dInt8);
        }

        return $scores;
    }

    /**
     * Symmetric 8-bit scalar quantization to int8 range [-127, 127].
     *
     * @param  array<int, float>  $vector
     * @return array<int, int>
     */
    private function quantizeInt8(array $vector): array
    {
        $maxAbs = 0.0;
        foreach ($vector as $val) {
            $abs = abs($val);
            if ($abs > $maxAbs) {
                $maxAbs = $abs;
            }
        }

        if ($maxAbs <= 0.0) {
            return array_fill(0, count($vector), 0);
        }

        $scale = (float) self::INT8_MAX / $maxAbs;
        $quantized = [];
        foreach ($vector as $val) {
            $q = (int) round($val * $scale);
            $quantized[] = max(-self::INT8_MAX, min(self::INT8_MAX, $q));
        }

        return $quantized;
    }

    /**
     * @param  array<int, int>  $a
     * @param  array<int, int>  $b
     */
    private function cosineSimilarityInt8(array $a, array $b): float
    {
        $dot = 0.0;
        $normA = 0.0;
        $normB = 0.0;
        $len = count($a);

        for ($i = 0; $i < $len; $i++) {
            $av = (float) $a[$i];
            $bv = (float) $b[$i];
            $dot += $av * $bv;
            $normA += $av * $av;
            $normB += $bv * $bv;
        }

        if ($normA <= 0.0 || $normB <= 0.0) {
            return 0.0;
        }

        return $dot / (sqrt($normA) * sqrt($normB));
    }

    /**
     * Assigns deterministic 1-based ranks sorted by score desc, doc_id asc.
     *
     * @param  array<string, float>  $scores
     * @return array<string, int>
     */
    private function assignDeterministicRanks(array $scores): array
    {
        $docIds = array_keys($scores);
        usort($docIds, static function (string $a, string $b) use ($scores): int {
            $cmp = $scores[$b] <=> $scores[$a];
            if ($cmp !== 0) {
                return $cmp;
            }

            return strcmp($a, $b);
        });

        /** @var array<string, int> $ranks */
        $ranks = [];
        foreach ($docIds as $idx => $docId) {
            $ranks[$docId] = $idx + 1;
        }

        return $ranks;
    }

    /**
     * @return array<int, string>
     */
    private function tokenize(string $text): array
    {
        $parts = preg_split('/[^a-z0-9]+/u', strtolower($text), -1, PREG_SPLIT_NO_EMPTY);

        return is_array($parts) ? $parts : [];
    }
}
