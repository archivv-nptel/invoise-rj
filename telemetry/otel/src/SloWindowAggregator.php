<?php

declare(strict_types=1);

namespace Telemetry\Otel;

final class SloWindowAggregator
{
    public const MAX_CPU_OVERHEAD_PCT = 1.5;
    public const DEFAULT_SLO_TARGET = 0.999;

    private float $maxCpuOverheadPct;
    private float $defaultSloTarget;

    public function __construct(
        float $maxCpuOverheadPct = self::MAX_CPU_OVERHEAD_PCT,
        float $defaultSloTarget = self::DEFAULT_SLO_TARGET
    ) {
        $this->maxCpuOverheadPct = max(0.1, $maxCpuOverheadPct);
        $this->defaultSloTarget = max(0.5, min(0.999999, $defaultSloTarget));
    }

    /**
     * Aggregates usage metering, calculates SLO error-budget burn-rate,
     * and evaluates the < 1.5% CPU instrumentation overhead SLA guard.
     *
     * @param list<array<string, mixed>> $spans
     * @param array<string, mixed> $usageMetrics
     * @param array<string, mixed> $sloConfig
     * @return array<string, mixed>
     */
    public function aggregate(
        array $spans,
        array $usageMetrics = [],
        array $sloConfig = [],
        ?float $observedCpuOverheadPct = null,
        int $windowSeconds = 300
    ): array {
        $startedNs = hrtime(true);

        $sloTarget = isset($sloConfig['slo_target']) && is_numeric($sloConfig['slo_target'])
            ? max(0.5, min(0.999999, (float) $sloConfig['slo_target']))
            : $this->defaultSloTarget;

        $totalRequests = count($spans);
        $errorRequests = 0;
        $totalTokens = 0;
        $totalCostUsd = 0.0;
        $durations = [];

        /** @var array<string, array{spans: int, errors: int, tokens: int, cost_usd: float}> $byService */
        $byService = [];

        foreach ($spans as $span) {
            $service = is_string($span['service'] ?? null) && trim($span['service']) !== ''
                ? trim($span['service'])
                : 'default';

            if (!isset($byService[$service])) {
                $byService[$service] = [
                    'spans' => 0,
                    'errors' => 0,
                    'tokens' => 0,
                    'cost_usd' => 0.0,
                ];
            }

            $byService[$service]['spans']++;

            $isError = $this->isErrorSpan($span);
            if ($isError) {
                $errorRequests++;
                $byService[$service]['errors']++;
            }

            $durationMs = isset($span['duration_ms']) && is_numeric($span['duration_ms'])
                ? max(0.0, (float) $span['duration_ms'])
                : 0.0;
            $durations[] = $durationMs;

            $tokens = isset($span['tokens_total']) && is_numeric($span['tokens_total'])
                ? max(0, (int) $span['tokens_total'])
                : 0;
            $totalTokens += $tokens;
            $byService[$service]['tokens'] += $tokens;

            $costUsd = isset($span['cost_usd']) && is_numeric($span['cost_usd'])
                ? max(0.0, (float) $span['cost_usd'])
                : 0.0;
            $totalCostUsd += $costUsd;
            $byService[$service]['cost_usd'] = round($byService[$service]['cost_usd'] + $costUsd, 6);
        }

        if (isset($usageMetrics['extra_tokens']) && is_numeric($usageMetrics['extra_tokens'])) {
            $totalTokens += max(0, (int) $usageMetrics['extra_tokens']);
        }

        if (isset($usageMetrics['extra_cost_usd']) && is_numeric($usageMetrics['extra_cost_usd'])) {
            $totalCostUsd += max(0.0, (float) $usageMetrics['extra_cost_usd']);
        }

        $errorRate = $totalRequests > 0 ? $errorRequests / $totalRequests : 0.0;
        $availability = 1.0 - $errorRate;
        $errorBudget = max(0.000001, 1.0 - $sloTarget);
        $burnRate = $errorRate / $errorBudget;
        $budgetRemainingPct = max(0.0, round((1.0 - min(1.0, $burnRate)) * 100.0, 4));

        $sloStatus = 'healthy';
        if ($burnRate >= 14.4) {
            $sloStatus = 'breached';
        } elseif ($burnRate >= 6.0) {
            $sloStatus = 'critical';
        } elseif ($burnRate >= 2.0) {
            $sloStatus = 'warning';
        }

        sort($durations);
        $latencySummary = [
            'avg' => $totalRequests > 0 ? round(array_sum($durations) / $totalRequests, 3) : 0.0,
            'p50' => $this->percentile($durations, 0.50),
            'p95' => $this->percentile($durations, 0.95),
            'p99' => $this->percentile($durations, 0.99),
            'max' => $totalRequests > 0 ? round($durations[$totalRequests - 1], 3) : 0.0,
        ];

        $elapsedMs = (hrtime(true) - $startedNs) / 1_000_000.0;
        $windowMs = max(1000.0, $windowSeconds * 1000.0);
        $measuredOverheadPct = round(($elapsedMs / $windowMs) * 100.0, 6);
        $effectiveCpuOverheadPct = $observedCpuOverheadPct !== null
            ? round(max(0.0, $observedCpuOverheadPct), 4)
            : $measuredOverheadPct;

        $withinSla = $effectiveCpuOverheadPct < $this->maxCpuOverheadPct;

        $billableUnits = (int) ceil($totalRequests + ($totalTokens / 1000.0));

        return [
            'window_seconds' => $windowSeconds,
            'slo' => [
                'target' => round($sloTarget, 6),
                'total_requests' => $totalRequests,
                'error_requests' => $errorRequests,
                'error_rate' => round($errorRate, 6),
                'availability' => round($availability, 6),
                'error_budget' => round($errorBudget, 6),
                'burn_rate' => round($burnRate, 4),
                'error_budget_remaining_pct' => $budgetRemainingPct,
                'status' => $sloStatus,
                'latency_ms' => $latencySummary,
            ],
            'usage_metering' => [
                'total_spans' => $totalRequests,
                'total_tokens' => $totalTokens,
                'total_cost_usd' => round($totalCostUsd, 6),
                'billable_units' => $billableUnits,
                'by_service' => $byService,
            ],
            'instrumentation_sla' => [
                'cpu_overhead_pct' => $effectiveCpuOverheadPct,
                'measured_processing_ms' => round($elapsedMs, 4),
                'max_cpu_overhead_pct' => $this->maxCpuOverheadPct,
                'within_sla' => $withinSla,
                'adaptive_shedding_recommended' => !$withinSla,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $span
     */
    private function isErrorSpan(array $span): bool
    {
        $status = is_string($span['status'] ?? null) ? strtoupper(trim($span['status'])) : 'OK';
        if ($status === 'ERROR' || ($span['error'] ?? false) === true) {
            return true;
        }

        return isset($span['http_status']) && is_numeric($span['http_status']) && (int) $span['http_status'] >= 500;
    }

    /**
     * @param list<float> $sortedValues
     */
    private function percentile(array $sortedValues, float $p): float
    {
        $count = count($sortedValues);
        if ($count === 0) {
            return 0.0;
        }

        $index = (int) ceil($p * $count) - 1;
        $clampedIndex = max(0, min($count - 1, $index));

        return round($sortedValues[$clampedIndex], 3);
    }
}
