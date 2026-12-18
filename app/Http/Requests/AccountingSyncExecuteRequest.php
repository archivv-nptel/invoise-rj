<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class AccountingSyncExecuteRequest extends FormRequest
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
            'provider' => ['required', 'string', 'in:xero,quickbooks,tally'],
            'lens_version' => ['nullable', 'string', 'max:64'],
            'invoice_number' => ['required', 'string', 'max:128'],
            'issue_date' => ['nullable', 'date_format:Y-m-d'],
            'due_date' => ['nullable', 'date_format:Y-m-d'],
            'currency' => ['required', 'string', 'size:3'],
            'customer_name' => ['required', 'string', 'max:255'],
            'lines' => ['required', 'array', 'min:1'],
            'lines.*.description' => ['required', 'string', 'max:255'],
            'lines.*.account_code' => ['required', 'string', 'max:64'],
            'lines.*.quantity' => ['required', 'numeric', 'gt:0'],
            'lines.*.unit_amount' => ['required', 'numeric', 'min:0'],
            'lines.*.tax_rate' => ['nullable', 'numeric', 'min:0', 'max:100'],
            'correlation_id' => ['nullable', 'string', 'max:128'],
            'simulate_sidecar_failure' => ['nullable', 'boolean'],
            'simulate_isolate_crash' => ['nullable', 'boolean'],
            'simulate_cpu_ms' => ['nullable', 'numeric', 'min:0'],
            'simulate_memory_bytes' => ['nullable', 'integer', 'min:0'],
        ];
    }
}
