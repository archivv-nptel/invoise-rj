<?php

declare(strict_types=1);

namespace Search\Meili;

final class Bm25LexicalScorer
{
    public const DEFAULT_K1 = 1.2;
    public const DEFAULT_B = 0.75;

    private float $k1;
    private float $b;

    public function __construct(
        float $k1 = self::DEFAULT_K1,
        float $b = self::DEFAULT_B
    ) {
        $this->k1 = max(0.0, $k1);
        $this->b = max(0.0, min(1.0, $b));
    }

    public function k1(): float
    {
        return $this->k1;
    }

    public function b(): float
    {
        return $this->b;
    }

    /**
     * Tokenizes input text into normalized lowercase alphanumeric terms.
     *
     * @return list<string>
     */
    public function tokenize(string $text): array
    {
        $lower = strtolower($text);
        $parts = preg_split('/[^a-z0-9]+/', $lower);
        if ($parts === false) {
            return [];
        }

        $tokens = [];
        foreach ($parts as $part) {
            if ($part !== '') {
                $tokens[] = $part;
            }
        }

        return $tokens;
    }

    /**
     * Scores documents against a lexical query using Okapi BM25 (k1=1.2, b=0.75).
     *
     * @param list<array<string, mixed>> $documents
     * @return list<array{id: string, bm25_score: float, lexical_rank: int, matched_terms: list<string>}>
     */
    public function score(string $query, array $documents): array
    {
        $docCount = count($documents);
        if ($docCount === 0) {
            return [];
        }

        $queryTokens = array_values(array_unique($this->tokenize($query)));

        /** @var array<string, array<string, int>> $termFreqsByDoc */
        $termFreqsByDoc = [];
        /** @var array<string, int> $docLengths */
        $docLengths = [];
        /** @var array<string, int> $docFreqs */
        $docFreqs = [];

        $totalLength = 0;

        foreach ($documents as $doc) {
            $docId = is_string($doc['id'] ?? null) ? $doc['id'] : '';
            if ($docId === '') {
                continue;
            }

            $text = $this->extractDocumentText($doc);
            $tokens = $this->tokenize($text);
            $length = count($tokens);

            $docLengths[$docId] = $length;
            $totalLength += $length;

            /** @var array<string, int> $tf */
            $tf = [];
            foreach ($tokens as $token) {
                $tf[$token] = ($tf[$token] ?? 0) + 1;
            }
            $termFreqsByDoc[$docId] = $tf;

            foreach (array_keys($tf) as $uniqueTerm) {
                $docFreqs[$uniqueTerm] = ($docFreqs[$uniqueTerm] ?? 0) + 1;
            }
        }

        $validDocCount = count($docLengths);
        if ($validDocCount === 0) {
            return [];
        }

        $avgDocLength = $totalLength > 0 ? ((float) $totalLength / (float) $validDocCount) : 1.0;

        /** @var list<array{id: string, bm25_score: float, matched_terms: list<string>}> $scored */
        $scored = [];

        foreach ($docLengths as $docId => $docLength) {
            $score = 0.0;
            $matchedTerms = [];
            $tfMap = $termFreqsByDoc[$docId];

            foreach ($queryTokens as $term) {
                $tf = $tfMap[$term] ?? 0;
                if ($tf === 0) {
                    continue;
                }

                $matchedTerms[] = $term;
                $df = $docFreqs[$term] ?? 0;
                $idf = log((((float) $validDocCount - (float) $df + 0.5) / ((float) $df + 0.5)) + 1.0);
                $denominator = (float) $tf + $this->k1 * (1.0 - $this->b + $this->b * ((float) $docLength / $avgDocLength));

                if ($denominator > 0.0) {
                    $score += $idf * (((float) $tf * ($this->k1 + 1.0)) / $denominator);
                }
            }

            $scored[] = [
                'id' => $docId,
                'bm25_score' => round($score, 6),
                'matched_terms' => $matchedTerms,
            ];
        }

        usort($scored, static function (array $a, array $b): int {
            $cmp = $b['bm25_score'] <=> $a['bm25_score'];
            if ($cmp !== 0) {
                return $cmp;
            }

            return strcmp($a['id'], $b['id']);
        });

        $ranked = [];
        foreach ($scored as $index => $entry) {
            $ranked[] = [
                'id' => $entry['id'],
                'bm25_score' => $entry['bm25_score'],
                'lexical_rank' => $index + 1,
                'matched_terms' => $entry['matched_terms'],
            ];
        }

        return $ranked;
    }

    /**
     * @param array<string, mixed> $document
     */
    private function extractDocumentText(array $document): string
    {
        $parts = [];
        foreach (['title', 'text', 'content', 'summary'] as $field) {
            if (is_string($document[$field] ?? null) && trim($document[$field]) !== '') {
                $parts[] = trim($document[$field]);
            }
        }

        return implode(' ', $parts);
    }
}
