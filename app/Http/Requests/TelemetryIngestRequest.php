<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

final class TelemetryIngestRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        return [
            'service_name' => ['required', 'string', 'min:1', 'max:128'],
            'environment' => ['sometimes', 'string', 'min:1', 'max:64'],
            'window_seconds' => ['sometimes', 'integer', 'min:1', 'max:86400'],
            'spans' => ['required', 'array', 'min:1'],
            'spans.*.trace_id' => ['required', 'string', 'min:1', 'max:128'],
            'spans.*.span_id' => ['required', 'string', 'min:1', 'max:128'],
            'spans.*.operation' => ['required', 'string', 'min:1', 'max:255'],
            'spans.*.service' => ['sometimes', 'string', 'min:1', 'max:128'],
            'spans.*.duration_ms' => ['required', 'numeric', 'min:0'],
            'spans.*.status' => ['sometimes', 'string', 'in:OK,ERROR,UNSET,ok,error,unset'],
            'spans.*.http_status' => ['sometimes', 'integer', 'min:100', 'max:599'],
            'spans.*.error' => ['sometimes', 'boolean'],
            'spans.*.error_code' => ['sometimes', 'nullable', 'string', 'max:128'],
            'spans.*.exception_type' => ['sometimes', 'nullable', 'string', 'max:255'],
            'spans.*.cost_usd' => ['sometimes', 'numeric', 'min:0'],
            'spans.*.tokens_total' => ['sometimes', 'integer', 'min:0'],
            'spans.*.cost_anomaly' => ['sometimes', 'boolean'],
            'spans.*.attributes' => ['sometimes', 'array'],
            'usage_metrics' => ['sometimes', 'array'],
            'slo_config' => ['sometimes', 'array'],
            'slo_config.slo_target' => ['sometimes', 'numeric', 'gt:0.5', 'lte:0.999999'],
            'slo_config.nominal_sample_rate' => ['sometimes', 'numeric', 'min:0', 'max:1'],
            'slo_config.high_latency_threshold_ms' => ['sometimes', 'numeric', 'min:1'],
            'slo_config.cost_anomaly_threshold_usd' => ['sometimes', 'numeric', 'min:0'],
            'slo_config.token_anomaly_threshold' => ['sometimes', 'integer', 'min:1'],
            'observed_cpu_overhead_pct' => ['sometimes', 'nullable', 'numeric', 'min:0', 'max:100'],
        ];
    }
}
