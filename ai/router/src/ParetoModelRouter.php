<?php

declare(strict_types=1);

namespace Ai\Router;

final class ParetoModelRouter
{
    public const SLA_P99_OVERHEAD_MS = 10.0;

    /** @var list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}> */
    private array $defaultCatalog;

    /**
     * @param list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}>|null $catalog
     */
    public function __construct(?array $catalog = null)
    {
        $this->defaultCatalog = $catalog ?? self::builtinCatalog();
    }

    /**
     * @return list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}>
     */
    public static function builtinCatalog(): array
    {
        return [
            [
                'id' => 'gemini-2.5-flash',
                'provider' => 'google',
                'cost_per_1k' => 0.00035,
                'p95_latency_ms' => 420.0,
                'quality_score' => 0.87,
                'max_tokens' => 1048576,
                'supports_tools' => true,
                'degraded_safe' => true,
            ],
            [
                'id' => 'gpt-4o-mini',
                'provider' => 'openai',
                'cost_per_1k' => 0.00060,
                'p95_latency_ms' => 540.0,
                'quality_score' => 0.88,
                'max_tokens' => 128000,
                'supports_tools' => true,
                'degraded_safe' => true,
            ],
            [
                'id' => 'claude-3-5-haiku',
                'provider' => 'anthropic',
                'cost_per_1k' => 0.00080,
                'p95_latency_ms' => 510.0,
                'quality_score' => 0.89,
                'max_tokens' => 200000,
                'supports_tools' => true,
                'degraded_safe' => false,
            ],
            [
                'id' => 'gpt-4o',
                'provider' => 'openai',
                'cost_per_1k' => 0.00500,
                'p95_latency_ms' => 1150.0,
                'quality_score' => 0.94,
                'max_tokens' => 128000,
                'supports_tools' => true,
                'degraded_safe' => false,
            ],
            [
                'id' => 'claude-3-7-sonnet',
                'provider' => 'anthropic',
                'cost_per_1k' => 0.00600,
                'p95_latency_ms' => 1320.0,
                'quality_score' => 0.96,
                'max_tokens' => 200000,
                'supports_tools' => true,
                'degraded_safe' => false,
            ],
        ];
    }

    /**
     * Selects the optimal model on the Pareto frontier over (cost_per_1k, p95_latency_ms, quality_score).
     *
     * @param array<string, mixed> $constraints
     * @param list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}>|null $candidates
     * @return array{
     *   selected_model: array<string, mixed>,
     *   pareto_frontier: list<array<string, mixed>>,
     *   dominated_models: list<string>,
     *   weights: array{cost: float, latency: float, quality: float},
     *   router_overhead_ms: float,
     *   sla_target_ms: float,
     *   sla_met: bool
     * }
     */
    public function select(array $constraints = [], ?array $candidates = null): array
    {
        $startNs = hrtime(true);

        $pool = $candidates ?? $this->defaultCatalog;
        $eligible = $this->filterEligible($pool, $constraints);

        if ($eligible === []) {
            throw new DomainException(
                'No candidate model satisfies the requested routing constraints.',
                'NO_ELIGIBLE_MODEL',
                422,
                ['constraints' => $constraints]
            );
        }

        $weights = $this->normalizeWeights($constraints);
        $frontier = [];
        /** @var list<string> $dominatedIds */
        $dominatedIds = [];

        foreach ($eligible as $i => $candidate) {
            $isDominated = false;
            foreach ($eligible as $j => $other) {
                if ($i === $j) {
                    continue;
                }
                if ($this->dominates($other, $candidate)) {
                    $isDominated = true;
                    break;
                }
            }

            if ($isDominated) {
                $dominatedIds[] = $candidate['id'];
            } else {
                $frontier[] = $candidate;
            }
        }

        $rankedFrontier = $this->rankFrontier($frontier, $weights);
        $selected = $rankedFrontier[0];

        $overheadMs = round((hrtime(true) - $startNs) / 1_000_000.0, 4);

        return [
            'selected_model' => $selected,
            'pareto_frontier' => $rankedFrontier,
            'dominated_models' => $dominatedIds,
            'weights' => $weights,
            'router_overhead_ms' => $overheadMs,
            'sla_target_ms' => self::SLA_P99_OVERHEAD_MS,
            'sla_met' => $overheadMs < self::SLA_P99_OVERHEAD_MS,
        ];
    }

    /**
     * @param list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}> $pool
     * @param array<string, mixed> $constraints
     * @return list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}>
     */
    private function filterEligible(array $pool, array $constraints): array
    {
        $maxCost = isset($constraints['max_cost_per_1k']) && is_numeric($constraints['max_cost_per_1k'])
            ? (float) $constraints['max_cost_per_1k']
            : null;
        $maxLatency = isset($constraints['max_latency_ms']) && is_numeric($constraints['max_latency_ms'])
            ? (float) $constraints['max_latency_ms']
            : null;
        $minQuality = isset($constraints['min_quality_score']) && is_numeric($constraints['min_quality_score'])
            ? (float) $constraints['min_quality_score']
            : null;
        $minTokens = isset($constraints['min_max_tokens']) && is_numeric($constraints['min_max_tokens'])
            ? (int) $constraints['min_max_tokens']
            : null;
        $requireTools = isset($constraints['require_tools']) && $constraints['require_tools'] === true;
        $preferredModel = isset($constraints['preferred_model']) && is_string($constraints['preferred_model'])
            ? trim($constraints['preferred_model'])
            : '';

        $eligible = [];
        foreach ($pool as $model) {
            if ($preferredModel !== '' && $model['id'] !== $preferredModel) {
                continue;
            }
            if ($maxCost !== null && $model['cost_per_1k'] > $maxCost) {
                continue;
            }
            if ($maxLatency !== null && $model['p95_latency_ms'] > $maxLatency) {
                continue;
            }
            if ($minQuality !== null && $model['quality_score'] < $minQuality) {
                continue;
            }
            if ($minTokens !== null && $model['max_tokens'] < $minTokens) {
                continue;
            }
            if ($requireTools && !$model['supports_tools']) {
                continue;
            }

            $eligible[] = $model;
        }

        return $eligible;
    }

    /**
     * Returns true if model A Pareto-dominates model B (lower cost, lower latency, higher quality).
     *
     * @param array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool} $a
     * @param array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool} $b
     */
    private function dominates(array $a, array $b): bool
    {
        $noWorse = $a['cost_per_1k'] <= $b['cost_per_1k']
            && $a['p95_latency_ms'] <= $b['p95_latency_ms']
            && $a['quality_score'] >= $b['quality_score'];

        if (!$noWorse) {
            return false;
        }

        return $a['cost_per_1k'] < $b['cost_per_1k']
            || $a['p95_latency_ms'] < $b['p95_latency_ms']
            || $a['quality_score'] > $b['quality_score'];
    }

    /**
     * @param array<string, mixed> $constraints
     * @return array{cost: float, latency: float, quality: float}
     */
    private function normalizeWeights(array $constraints): array
    {
        $cost = isset($constraints['cost_weight']) && is_numeric($constraints['cost_weight'])
            ? max(0.0, (float) $constraints['cost_weight'])
            : 0.34;
        $latency = isset($constraints['latency_weight']) && is_numeric($constraints['latency_weight'])
            ? max(0.0, (float) $constraints['latency_weight'])
            : 0.33;
        $quality = isset($constraints['quality_weight']) && is_numeric($constraints['quality_weight'])
            ? max(0.0, (float) $constraints['quality_weight'])
            : 0.33;

        $sum = $cost + $latency + $quality;
        if ($sum <= 0.0) {
            return ['cost' => 0.34, 'latency' => 0.33, 'quality' => 0.33];
        }

        return [
            'cost' => round($cost / $sum, 4),
            'latency' => round($latency / $sum, 4),
            'quality' => round($quality / $sum, 4),
        ];
    }

    /**
     * @param list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}> $frontier
     * @param array{cost: float, latency: float, quality: float} $weights
     * @return list<array<string, mixed>>
     */
    private function rankFrontier(array $frontier, array $weights): array
    {
        $costs = array_column($frontier, 'cost_per_1k');
        $latencies = array_column($frontier, 'p95_latency_ms');
        $qualities = array_column($frontier, 'quality_score');

        $minCost = (float) min($costs);
        $maxCost = (float) max($costs);
        $minLatency = (float) min($latencies);
        $maxLatency = (float) max($latencies);
        $minQuality = (float) min($qualities);
        $maxQuality = (float) max($qualities);

        /** @var list<array<string, mixed>> $scored */
        $scored = [];
        foreach ($frontier as $model) {
            $costNorm = $maxCost > $minCost
                ? ($maxCost - $model['cost_per_1k']) / ($maxCost - $minCost)
                : 1.0;
            $latencyNorm = $maxLatency > $minLatency
                ? ($maxLatency - $model['p95_latency_ms']) / ($maxLatency - $minLatency)
                : 1.0;
            $qualityNorm = $maxQuality > $minQuality
                ? ($model['quality_score'] - $minQuality) / ($maxQuality - $minQuality)
                : 1.0;

            $compositeScore = round(
                ($weights['cost'] * $costNorm)
                + ($weights['latency'] * $latencyNorm)
                + ($weights['quality'] * $qualityNorm),
                6
            );

            $scored[] = array_merge($model, [
                'pareto_score' => $compositeScore,
            ]);
        }

        usort($scored, static function (array $left, array $right): int {
            $scoreCmp = (float) $right['pareto_score'] <=> (float) $left['pareto_score'];
            if ($scoreCmp !== 0) {
                return $scoreCmp;
            }

            $qualityCmp = (float) $right['quality_score'] <=> (float) $left['quality_score'];
            if ($qualityCmp !== 0) {
                return $qualityCmp;
            }

            $costCmp = (float) $left['cost_per_1k'] <=> (float) $right['cost_per_1k'];
            if ($costCmp !== 0) {
                return $costCmp;
            }

            return strcmp((string) $left['id'], (string) $right['id']);
        });

        return $scored;
    }
}
