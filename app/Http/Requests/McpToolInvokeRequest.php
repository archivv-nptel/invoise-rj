<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class McpToolInvokeRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, list<string>>
     */
    public function rules(): array
    {
        return [
            'tool_name' => ['required', 'string', 'max:128'],
            'arguments' => ['present', 'array'],
            'capability_token' => ['sometimes', 'nullable', 'string', 'max:4096'],
            'tool_schema' => ['sometimes', 'nullable', 'array'],
            'simulate_degraded' => ['sometimes', 'boolean'],
            'correlation_id' => ['sometimes', 'nullable', 'string', 'max:128'],
        ];
    }
}
