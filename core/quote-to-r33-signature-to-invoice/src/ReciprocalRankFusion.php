<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class ReciprocalRankFusion
{
    private int $k;

    public function __construct(int $k = 60)
    {
        if ($k < 1) {
            throw DomainException::validation('Reciprocal rank fusion constant k must be >= 1.', [
                'k' => $k,
            ]);
        }

        $this->k = $k;
    }

    /**
     * @param array<string, list<array{doc_id: string, source?: string, score?: float, payload?: array<string, mixed>}>> $rankedLists
     * @return list<array{doc_id: string, rrf_score: float, sources: list<string>, source_ranks: array<string, int>, payload: array<string, mixed>}>
     */
    public function fuse(array $rankedLists, int $limit = 50): array
    {
        if ($limit < 0) {
            throw DomainException::validation('Reciprocal rank fusion limit must be >= 0.', [
                'limit' => $limit,
            ]);
        }

        if ($limit === 0 || $rankedLists === []) {
            return [];
        }

        /** @var array<string, array{doc_id: string, rrf_score: float, sources: list<string>, source_ranks: array<string, int>, payload: array<string, mixed>}> $aggregated */
        $aggregated = [];

        foreach ($rankedLists as $listKey => $entries) {
            $seenInSource = [];
            $rank = 0;

            foreach ($entries as $entry) {
                $docId = $entry['doc_id'];
                if (isset($seenInSource[$docId])) {
                    continue;
                }
                $seenInSource[$docId] = true;
                $rank++;

                $sourceName = $entry['source'] ?? $listKey;
                $contribution = 1.0 / ($this->k + $rank);
                $payload = $entry['payload'] ?? [];

                if (!isset($aggregated[$docId])) {
                    $aggregated[$docId] = [
                        'doc_id' => $docId,
                        'rrf_score' => $contribution,
                        'sources' => [$sourceName],
                        'source_ranks' => [$sourceName => $rank],
                        'payload' => $payload,
                    ];
                } else {
                    $aggregated[$docId]['rrf_score'] += $contribution;
                    if (!in_array($sourceName, $aggregated[$docId]['sources'], true)) {
                        $aggregated[$docId]['sources'][] = $sourceName;
                    }
                    if (!isset($aggregated[$docId]['source_ranks'][$sourceName])) {
                        $aggregated[$docId]['source_ranks'][$sourceName] = $rank;
                    }
                    if ($payload !== []) {
                        $aggregated[$docId]['payload'] = array_merge($payload, $aggregated[$docId]['payload']);
                    }
                }
            }
        }

        $results = array_values($aggregated);

        usort(
            $results,
            static function (array $a, array $b): int {
                $scoreCmp = $b['rrf_score'] <=> $a['rrf_score'];
                if ($scoreCmp !== 0) {
                    return $scoreCmp;
                }

                return strcmp($a['doc_id'], $b['doc_id']);
            }
        );

        return array_slice($results, 0, $limit);
    }
}
