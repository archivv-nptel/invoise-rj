<?php

declare(strict_types=1);

namespace Search\Meili;

final class HybridRrfRanker
{
    public const DEFAULT_RRF_K = 60;
    public const P95_SLA_MS = 45.0;
    private const MAX_LATENCY_WINDOW = 1000;

    private Bm25LexicalScorer $bm25Scorer;
    private int $defaultRrfK;
    private float $p95SlaMs;

    /** @var list<float> */
    private array $latencySamplesMs = [];

    public function __construct(
        ?Bm25LexicalScorer $bm25Scorer = null,
        int $defaultRrfK = self::DEFAULT_RRF_K,
        float $p95SlaMs = self::P95_SLA_MS
    ) {
        $this->bm25Scorer = $bm25Scorer ?? new Bm25LexicalScorer();
        $this->defaultRrfK = max(1, $defaultRrfK);
        $this->p95SlaMs = max(1.0, $p95SlaMs);
    }

    /**
     * Quantizes a float embedding vector into signed 8-bit integers [-127, 127].
     *
     * @param list<float> $vector
     * @return array{values: list<int>, scale: float}
     */
    public function quantizeVector(array $vector): array
    {
        if ($vector === []) {
            return [
                'values' => [],
                'scale' => 1.0,
            ];
        }

        $maxAbs = 0.0;
        foreach ($vector as $component) {
            $abs = abs($component);
            if ($abs > $maxAbs) {
                $maxAbs = $abs;
            }
        }

        if ($maxAbs <= 0.0) {
            return [
                'values' => array_fill(0, count($vector), 0),
                'scale' => 1.0,
            ];
        }

        $scale = $maxAbs / 127.0;
        $quantized = [];
        foreach ($vector as $component) {
            $q = (int) round($component / $scale);
            $quantized[] = max(-127, min(127, $q));
        }

        return [
            'values' => $quantized,
            'scale' => $scale,
        ];
    }

    /**
     * Computes cosine similarity over int8-quantized embeddings.
     *
     * @param list<float> $vecA
     * @param list<float> $vecB
     */
    public function quantizedCosineSimilarity(array $vecA, array $vecB): float
    {
        $dimensions = min(count($vecA), count($vecB));
        if ($dimensions === 0) {
            return 0.0;
        }

        $qA = $this->quantizeVector(array_slice($vecA, 0, $dimensions))['values'];
        $qB = $this->quantizeVector(array_slice($vecB, 0, $dimensions))['values'];

        $dot = 0;
        $normA = 0;
        $normB = 0;

        for ($i = 0; $i < $dimensions; $i++) {
            $a = $qA[$i];
            $b = $qB[$i];
            $dot += $a * $b;
            $normA += $a * $a;
            $normB += $b * $b;
        }

        if ($normA === 0 || $normB === 0) {
            return 0.0;
        }

        $similarity = (float) $dot / (sqrt((float) $normA) * sqrt((float) $normB));

        return round(max(-1.0, min(1.0, $similarity)), 6);
    }

    /**
     * Executes tenant-isolated BM25 + quantized ANN cosine similarity with Reciprocal Rank Fusion (1 / (k + rank)).
     *
     * @param list<array<string, mixed>> $documents
     * @param list<float>|null $queryVector
     * @param array<string, float>|null $externalVectorScores
     * @return array<string, mixed>
     */
    public function rank(
        string $tenantId,
        string $query,
        array $documents,
        ?array $queryVector = null,
        ?array $externalVectorScores = null,
        int $topK = 10,
        ?int $rrfK = null,
        bool $lexicalOnly = false
    ): array {
        $startedNs = hrtime(true);
        $effectiveRrfK = $rrfK !== null ? max(1, $rrfK) : $this->defaultRrfK;
        $effectiveTopK = max(1, min(100, $topK));

        /** @var list<array<string, mixed>> $tenantDocs */
        $tenantDocs = [];
        /** @var array<string, array<string, mixed>> $docsById */
        $docsById = [];
        $isolatedExcludedCount = 0;

        foreach ($documents as $doc) {
            $docId = is_string($doc['id'] ?? null) ? trim($doc['id']) : '';
            if ($docId === '') {
                continue;
            }

            $docTenant = is_string($doc['tenant_id'] ?? null) && trim($doc['tenant_id']) !== ''
                ? trim($doc['tenant_id'])
                : $tenantId;

            if (!hash_equals($tenantId, $docTenant)) {
                $isolatedExcludedCount++;
                continue;
            }

            $doc['id'] = $docId;
            $doc['tenant_id'] = $tenantId;
            $tenantDocs[] = $doc;
            $docsById[$docId] = $doc;
        }

        $lexicalRanked = $this->bm25Scorer->score($query, $tenantDocs);
        /** @var array<string, array{bm25_score: float, lexical_rank: int, matched_terms: list<string>}> $lexicalById */
        $lexicalById = [];
        foreach ($lexicalRanked as $entry) {
            $lexicalById[$entry['id']] = [
                'bm25_score' => $entry['bm25_score'],
                'lexical_rank' => $entry['lexical_rank'],
                'matched_terms' => $entry['matched_terms'],
            ];
        }

        /** @var array<string, array{vector_score: float, vector_rank: int}> $vectorById */
        $vectorById = [];
        $vectorUsed = false;

        if (!$lexicalOnly) {
            /** @var list<array{id: string, vector_score: float}> $vectorScored */
            $vectorScored = [];

            if ($externalVectorScores !== null) {
                foreach ($docsById as $docId => $_doc) {
                    if (array_key_exists($docId, $externalVectorScores)) {
                        $vectorScored[] = [
                            'id' => $docId,
                            'vector_score' => round($externalVectorScores[$docId], 6),
                        ];
                    }
                }
            } elseif ($queryVector !== null && $queryVector !== []) {
                foreach ($docsById as $docId => $doc) {
                    $docVector = $this->extractFloatVector($doc['vector'] ?? null);
                    if ($docVector !== []) {
                        $vectorScored[] = [
                            'id' => $docId,
                            'vector_score' => $this->quantizedCosineSimilarity($queryVector, $docVector),
                        ];
                    }
                }
            }

            if ($vectorScored !== []) {
                $vectorUsed = true;
                usort($vectorScored, static function (array $a, array $b): int {
                    $cmp = $b['vector_score'] <=> $a['vector_score'];
                    if ($cmp !== 0) {
                        return $cmp;
                    }

                    return strcmp($a['id'], $b['id']);
                });

                foreach ($vectorScored as $index => $entry) {
                    $vectorById[$entry['id']] = [
                        'vector_score' => $entry['vector_score'],
                        'vector_rank' => $index + 1,
                    ];
                }
            }
        }

        /** @var list<array<string, mixed>> $fused */
        $fused = [];

        foreach ($docsById as $docId => $doc) {
            $lex = $lexicalById[$docId] ?? null;
            $vec = $vectorById[$docId] ?? null;

            $lexicalRank = $lex !== null ? $lex['lexical_rank'] : null;
            $bm25Score = $lex !== null ? $lex['bm25_score'] : 0.0;
            $matchedTerms = $lex !== null ? $lex['matched_terms'] : [];

            $vectorRank = $vec !== null ? $vec['vector_rank'] : null;
            $vectorScore = $vec !== null ? $vec['vector_score'] : 0.0;

            $lexicalRrf = $lexicalRank !== null ? (1.0 / (float) ($effectiveRrfK + $lexicalRank)) : 0.0;
            $vectorRrf = $vectorRank !== null ? (1.0 / (float) ($effectiveRrfK + $vectorRank)) : 0.0;
            $rrfScore = round($lexicalRrf + $vectorRrf, 6);

            $hit = [
                'id' => $docId,
                'tenant_id' => $tenantId,
                'rrf_score' => $rrfScore,
                'bm25_score' => $bm25Score,
                'lexical_rank' => $lexicalRank,
                'vector_score' => $vectorScore,
                'vector_rank' => $vectorRank,
                'matched_terms' => $matchedTerms,
            ];

            if (is_string($doc['title'] ?? null) && trim($doc['title']) !== '') {
                $hit['title'] = trim($doc['title']);
            }
            if (isset($doc['metadata']) && is_array($doc['metadata'])) {
                $hit['metadata'] = $doc['metadata'];
            }

            $fused[] = $hit;
        }

        usort($fused, static function (array $a, array $b): int {
            $cmp = $b['rrf_score'] <=> $a['rrf_score'];
            if ($cmp !== 0) {
                return $cmp;
            }
            $cmp = $b['bm25_score'] <=> $a['bm25_score'];
            if ($cmp !== 0) {
                return $cmp;
            }
            $cmp = $b['vector_score'] <=> $a['vector_score'];
            if ($cmp !== 0) {
                return $cmp;
            }

            return strcmp((string) $a['id'], (string) $b['id']);
        });

        $hits = array_slice($fused, 0, $effectiveTopK);
        $latencyMs = round((hrtime(true) - $startedNs) / 1_000_000.0, 3);
        $this->recordLatency($latencyMs);
        $p95LatencyMs = $this->p95LatencyMs();

        return [
            'mode' => $lexicalOnly ? 'lexical_only_fallback' : ($vectorUsed ? 'hybrid_rrf' : 'lexical_only'),
            'rrf_k' => $effectiveRrfK,
            'bm25_k1' => $this->bm25Scorer->k1(),
            'bm25_b' => $this->bm25Scorer->b(),
            'vector_quantization' => 'int8_scalar',
            'total_candidates' => count($tenantDocs),
            'isolated_excluded_count' => $isolatedExcludedCount,
            'returned_count' => count($hits),
            'latency_ms' => $latencyMs,
            'p95_latency_ms' => $p95LatencyMs,
            'sla_p95_ms' => $this->p95SlaMs,
            'within_sla' => $p95LatencyMs < $this->p95SlaMs,
            'hits' => $hits,
        ];
    }

    public function p95LatencyMs(): float
    {
        if ($this->latencySamplesMs === []) {
            return 0.0;
        }

        $sorted = $this->latencySamplesMs;
        sort($sorted, SORT_NUMERIC);
        $count = count($sorted);
        $index = (int) ceil(0.95 * (float) $count) - 1;
        $clampedIndex = max(0, min($count - 1, $index));

        return round($sorted[$clampedIndex], 3);
    }

    public function slaP95Ms(): float
    {
        return $this->p95SlaMs;
    }

    private function recordLatency(float $latencyMs): void
    {
        $this->latencySamplesMs[] = $latencyMs;
        if (count($this->latencySamplesMs) > self::MAX_LATENCY_WINDOW) {
            array_shift($this->latencySamplesMs);
        }
    }

    /**
     * @param mixed $rawVector
     * @return list<float>
     */
    private function extractFloatVector(mixed $rawVector): array
    {
        if (!is_array($rawVector) || !array_is_list($rawVector)) {
            return [];
        }

        $result = [];
        foreach ($rawVector as $value) {
            if (!is_numeric($value)) {
                return [];
            }
            $result[] = (float) $value;
        }

        return $result;
    }
}
