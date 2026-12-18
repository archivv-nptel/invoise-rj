<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

final class CiQualityRunRequest extends FormRequest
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
            'suite_name' => ['required', 'string', 'min:1', 'max:128'],
            'git_sha' => ['sometimes', 'string', 'min:1', 'max:64'],
            'fixtures' => ['required', 'array', 'min:1'],
            'fixtures.*.name' => ['required', 'string', 'min:1', 'max:128'],
            'fixtures.*.kind' => ['sometimes', 'string', 'in:contract,load,regression,security,CONTRACT,LOAD,REGRESSION,SECURITY'],
            'fixtures.*.duration_seconds' => ['required', 'numeric', 'min:0'],
            'fixtures.*.passed' => ['sometimes', 'boolean'],
            'baseline_schema' => ['sometimes', 'array'],
            'candidate_schema' => ['sometimes', 'array'],
            'idor_fuzz_config' => ['sometimes', 'array'],
            'idor_fuzz_config.target_tenants' => ['sometimes', 'array'],
            'idor_fuzz_config.target_tenants.*' => ['string', 'min:1', 'max:64'],
            'idor_fuzz_config.vector_count' => ['sometimes', 'integer', 'min:4', 'max:64'],
            'idor_fuzz_config.seed' => ['sometimes', 'string', 'min:1', 'max:128'],
            'observed_runtime_seconds' => ['sometimes', 'nullable', 'numeric', 'min:0'],
            'runtime_sla_budget_seconds' => ['sometimes', 'nullable', 'numeric', 'gt:0', 'lte:480'],
        ];
    }
}
