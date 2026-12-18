<?php

declare(strict_types=1);

namespace Telemetry\Otel;

final class AdaptiveTraceSampler
{
    public const DEFAULT_NOMINAL_SAMPLE_RATE = 0.10;
    public const DEFAULT_HIGH_LATENCY_THRESHOLD_MS = 1000.0;
    public const DEFAULT_COST_ANOMALY_THRESHOLD_USD = 0.50;
    public const DEFAULT_TOKEN_ANOMALY_THRESHOLD = 50000;

    private float $defaultNominalSampleRate;
    private float $defaultHighLatencyThresholdMs;
    private float $defaultCostAnomalyThresholdUsd;
    private int $defaultTokenAnomalyThreshold;

    public function __construct(
        float $defaultNominalSampleRate = self::DEFAULT_NOMINAL_SAMPLE_RATE,
        float $defaultHighLatencyThresholdMs = self::DEFAULT_HIGH_LATENCY_THRESHOLD_MS,
        float $defaultCostAnomalyThresholdUsd = self::DEFAULT_COST_ANOMALY_THRESHOLD_USD,
        int $defaultTokenAnomalyThreshold = self::DEFAULT_TOKEN_ANOMALY_THRESHOLD
    ) {
        $this->defaultNominalSampleRate = max(0.0, min(1.0, $defaultNominalSampleRate));
        $this->defaultHighLatencyThresholdMs = max(1.0, $defaultHighLatencyThresholdMs);
        $this->defaultCostAnomalyThresholdUsd = max(0.0, $defaultCostAnomalyThresholdUsd);
        $this->defaultTokenAnomalyThreshold = max(1, $defaultTokenAnomalyThreshold);
    }

    /**
     * Head + tail-based adaptive telemetry sampler.
     * Guarantees 100% retention of error spans, high-latency spans, and cost-anomaly spans,
     * while applying deterministic probabilistic head sampling to nominal spans.
     *
     * @param list<array<string, mixed>> $spans
     * @param array<string, mixed> $policy
     * @return array<string, mixed>
     */
    public function sample(array $spans, array $policy = []): array
    {
        $nominalRate = isset($policy['nominal_sample_rate']) && is_numeric($policy['nominal_sample_rate'])
            ? max(0.0, min(1.0, (float) $policy['nominal_sample_rate']))
            : $this->defaultNominalSampleRate;

        $latencyThresholdMs = isset($policy['high_latency_threshold_ms']) && is_numeric($policy['high_latency_threshold_ms'])
            ? max(1.0, (float) $policy['high_latency_threshold_ms'])
            : $this->defaultHighLatencyThresholdMs;

        $costThresholdUsd = isset($policy['cost_anomaly_threshold_usd']) && is_numeric($policy['cost_anomaly_threshold_usd'])
            ? max(0.0, (float) $policy['cost_anomaly_threshold_usd'])
            : $this->defaultCostAnomalyThresholdUsd;

        $tokenThreshold = isset($policy['token_anomaly_threshold']) && is_numeric($policy['token_anomaly_threshold'])
            ? max(1, (int) $policy['token_anomaly_threshold'])
            : $this->defaultTokenAnomalyThreshold;

        $sampledSpans = [];
        $droppedCount = 0;

        $errorTotal = 0;
        $errorRetained = 0;
        $highLatencyTotal = 0;
        $highLatencyRetained = 0;
        $costAnomalyTotal = 0;
        $costAnomalyRetained = 0;
        $nominalRetained = 0;

        foreach ($spans as $span) {
            $isError = $this->isErrorSpan($span);
            $isHighLatency = $this->isHighLatencySpan($span, $latencyThresholdMs);
            $isCostAnomaly = $this->isCostAnomalySpan($span, $costThresholdUsd, $tokenThreshold);

            if ($isError) {
                $errorTotal++;
            }
            if ($isHighLatency) {
                $highLatencyTotal++;
            }
            if ($isCostAnomaly) {
                $costAnomalyTotal++;
            }

            if ($isError) {
                $errorRetained++;
                if ($isHighLatency) {
                    $highLatencyRetained++;
                }
                if ($isCostAnomaly) {
                    $costAnomalyRetained++;
                }
                $sampledSpans[] = $this->annotateSpan($span, 'tail_retain', 'tail_error');
                continue;
            }

            if ($isHighLatency) {
                $highLatencyRetained++;
                if ($isCostAnomaly) {
                    $costAnomalyRetained++;
                }
                $sampledSpans[] = $this->annotateSpan($span, 'tail_retain', 'tail_high_latency');
                continue;
            }

            if ($isCostAnomaly) {
                $costAnomalyRetained++;
                $sampledSpans[] = $this->annotateSpan($span, 'tail_retain', 'tail_cost_anomaly');
                continue;
            }

            $traceId = is_string($span['trace_id'] ?? null) ? $span['trace_id'] : '';
            $spanId = is_string($span['span_id'] ?? null) ? $span['span_id'] : '';

            if ($this->shouldHeadSample($traceId, $spanId, $nominalRate)) {
                $nominalRetained++;
                $sampledSpans[] = $this->annotateSpan($span, 'head_retain', 'head_probabilistic');
            } else {
                $droppedCount++;
            }
        }

        $totalSpans = count($spans);
        $retainedCount = count($sampledSpans);
        $anomalyTotal = $highLatencyTotal + $costAnomalyTotal;
        $anomalyRetained = $highLatencyRetained + $costAnomalyRetained;

        return [
            'sampled_spans' => $sampledSpans,
            'total_spans' => $totalSpans,
            'retained_count' => $retainedCount,
            'dropped_count' => $droppedCount,
            'effective_sample_rate' => $totalSpans > 0 ? round($retainedCount / $totalSpans, 6) : 0.0,
            'error_retention_rate' => $errorTotal > 0 ? round($errorRetained / $errorTotal, 6) : 1.0,
            'high_latency_retention_rate' => $highLatencyTotal > 0 ? round($highLatencyRetained / $highLatencyTotal, 6) : 1.0,
            'cost_anomaly_retention_rate' => $costAnomalyTotal > 0 ? round($costAnomalyRetained / $costAnomalyTotal, 6) : 1.0,
            'anomaly_retention_rate' => $anomalyTotal > 0 ? round($anomalyRetained / $anomalyTotal, 6) : 1.0,
            'retention_breakdown' => [
                'error' => $errorRetained,
                'high_latency' => $highLatencyRetained,
                'cost_anomaly' => $costAnomalyRetained,
                'nominal_head' => $nominalRetained,
            ],
            'policy_applied' => [
                'nominal_sample_rate' => $nominalRate,
                'high_latency_threshold_ms' => $latencyThresholdMs,
                'cost_anomaly_threshold_usd' => $costThresholdUsd,
                'token_anomaly_threshold' => $tokenThreshold,
            ],
        ];
    }

    public function deterministicBucket(string $traceId, string $spanId): float
    {
        $digest = hash('sha256', $traceId . ':' . $spanId);
        $prefixInt = (int) hexdec(substr($digest, 0, 8));

        return $prefixInt / 4294967296.0;
    }

    /**
     * @param array<string, mixed> $span
     */
    private function isErrorSpan(array $span): bool
    {
        $status = is_string($span['status'] ?? null) ? strtoupper(trim($span['status'])) : 'OK';
        if ($status === 'ERROR') {
            return true;
        }

        if (($span['error'] ?? false) === true) {
            return true;
        }

        if (isset($span['http_status']) && is_numeric($span['http_status']) && (int) $span['http_status'] >= 500) {
            return true;
        }

        if (is_string($span['error_code'] ?? null) && trim($span['error_code']) !== '') {
            return true;
        }

        return is_string($span['exception_type'] ?? null) && trim($span['exception_type']) !== '';
    }

    /**
     * @param array<string, mixed> $span
     */
    private function isHighLatencySpan(array $span, float $thresholdMs): bool
    {
        $durationMs = isset($span['duration_ms']) && is_numeric($span['duration_ms'])
            ? (float) $span['duration_ms']
            : 0.0;

        return $durationMs >= $thresholdMs;
    }

    /**
     * @param array<string, mixed> $span
     */
    private function isCostAnomalySpan(array $span, float $costThresholdUsd, int $tokenThreshold): bool
    {
        if (($span['cost_anomaly'] ?? false) === true) {
            return true;
        }

        $costUsd = isset($span['cost_usd']) && is_numeric($span['cost_usd'])
            ? (float) $span['cost_usd']
            : 0.0;

        if ($costUsd >= $costThresholdUsd) {
            return true;
        }

        $tokensTotal = isset($span['tokens_total']) && is_numeric($span['tokens_total'])
            ? (int) $span['tokens_total']
            : 0;

        return $tokensTotal >= $tokenThreshold;
    }

    private function shouldHeadSample(string $traceId, string $spanId, float $sampleRate): bool
    {
        if ($sampleRate <= 0.0) {
            return false;
        }

        if ($sampleRate >= 1.0) {
            return true;
        }

        return $this->deterministicBucket($traceId, $spanId) < $sampleRate;
    }

    /**
     * @param array<string, mixed> $span
     * @return array<string, mixed>
     */
    private function annotateSpan(array $span, string $decision, string $reason): array
    {
        $span['sampling_decision'] = $decision;
        $span['sampling_reason'] = $reason;

        return $span;
    }
}
