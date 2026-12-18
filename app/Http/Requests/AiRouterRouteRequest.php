<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

final class AiRouterRouteRequest extends FormRequest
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
            'messages' => ['required', 'array', 'min:1'],
            'messages.*.role' => ['required', 'string', 'in:system,user,assistant,tool'],
            'messages.*.content' => ['required', 'string', 'min:1'],
            'dlp_policy' => ['sometimes', 'string', 'in:redact,block,redact_only'],
            'temperature' => ['sometimes', 'numeric', 'min:0', 'max:2'],
            'max_tokens' => ['sometimes', 'integer', 'min:1', 'max:32768'],
            'simulate_upstream_failure' => ['sometimes', 'boolean'],
            'routing' => ['sometimes', 'array'],
            'routing.cost_weight' => ['sometimes', 'numeric', 'min:0'],
            'routing.latency_weight' => ['sometimes', 'numeric', 'min:0'],
            'routing.quality_weight' => ['sometimes', 'numeric', 'min:0'],
            'routing.max_cost_per_1k' => ['sometimes', 'numeric', 'min:0'],
            'routing.max_latency_ms' => ['sometimes', 'numeric', 'min:0'],
            'routing.min_quality_score' => ['sometimes', 'numeric', 'min:0', 'max:1'],
            'routing.min_max_tokens' => ['sometimes', 'integer', 'min:1'],
            'routing.require_tools' => ['sometimes', 'boolean'],
            'routing.preferred_model' => ['sometimes', 'string', 'max:128'],
        ];
    }
}
