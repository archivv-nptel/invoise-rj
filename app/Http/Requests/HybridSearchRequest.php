<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

final class HybridSearchRequest extends FormRequest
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
            'index_name' => ['sometimes', 'string', 'max:128'],
            'query' => ['required', 'string', 'min:1', 'max:1024'],
            'query_vector' => ['sometimes', 'nullable', 'array'],
            'query_vector.*' => ['numeric'],
            'top_k' => ['sometimes', 'integer', 'min:1', 'max:100'],
            'rrf_k' => ['sometimes', 'integer', 'min:1', 'max:1000'],
            'documents' => ['required', 'array', 'min:1'],
            'documents.*.id' => ['required', 'string', 'max:128'],
            'documents.*.text' => ['sometimes', 'string'],
            'documents.*.title' => ['sometimes', 'string'],
            'documents.*.content' => ['sometimes', 'string'],
            'documents.*.tenant_id' => ['sometimes', 'string', 'max:64'],
            'documents.*.vector' => ['sometimes', 'nullable', 'array'],
            'documents.*.vector.*' => ['numeric'],
            'documents.*.metadata' => ['sometimes', 'array'],
            'filters' => ['sometimes', 'array'],
        ];
    }
}
