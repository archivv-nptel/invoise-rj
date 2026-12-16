<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class QuoteToR33SignatureToInvoiceExecuteRequest extends FormRequest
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
            'quote_id' => ['required', 'string', 'max:128'],
            'client_id' => ['required', 'string', 'max:128'],
            'currency' => ['required', 'string', 'size:3'],
            'line_items' => ['required', 'array', 'min:1', 'max:200'],
            'line_items.*.description' => ['required', 'string', 'max:255'],
            'line_items.*.quantity' => ['required', 'numeric', 'gt:0'],
            'line_items.*.unit_price' => ['required', 'numeric', 'gte:0'],
            'line_items.*.tax_rate' => ['sometimes', 'numeric', 'gte:0', 'lte:100'],
            'r33_envelope_id' => ['sometimes', 'nullable', 'string', 'max:128'],
            'r33_signer_email' => ['sometimes', 'nullable', 'email', 'max:255'],
            'query_text' => ['sometimes', 'nullable', 'string', 'max:512'],
            'filters' => ['sometimes', 'array'],
            'allowed_doc_ids' => ['sometimes', 'array'],
            'allowed_doc_ids.*' => ['integer', 'gte:0'],
            'limit' => ['sometimes', 'integer', 'min:1', 'max:200'],
            'cursor' => ['sometimes', 'nullable', 'string', 'max:1024'],
            'correlation_id' => ['sometimes', 'nullable', 'string', 'max:128'],
        ];
    }
}
