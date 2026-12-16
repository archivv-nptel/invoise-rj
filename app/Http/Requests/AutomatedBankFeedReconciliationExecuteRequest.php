<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class AutomatedBankFeedReconciliationExecuteRequest extends FormRequest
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
            'bank_account_id' => ['required', 'string', 'max:128'],
            'currency' => ['required', 'string', 'size:3'],
            'target' => ['sometimes', 'string', 'max:128'],
            'date_tolerance_days' => ['sometimes', 'integer', 'min:0', 'max:90'],
            'correlation_id' => ['sometimes', 'nullable', 'string', 'max:128'],
            'transactions' => ['required', 'array', 'min:1'],
            'transactions.*.id' => ['required', 'string', 'max:128'],
            'transactions.*.amount_cents' => ['required', 'integer', 'min:1'],
            'transactions.*.currency' => ['required', 'string', 'size:3'],
            'transactions.*.reference' => ['present', 'nullable', 'string', 'max:256'],
            'transactions.*.booked_at' => ['required', 'string', 'max:32'],
            'invoices' => ['present', 'array'],
            'invoices.*.id' => ['required', 'string', 'max:128'],
            'invoices.*.invoice_number' => ['required', 'string', 'max:128'],
            'invoices.*.amount_cents' => ['required', 'integer', 'min:1'],
            'invoices.*.currency' => ['required', 'string', 'size:3'],
            'invoices.*.issued_at' => ['required', 'string', 'max:32'],
        ];
    }
}
