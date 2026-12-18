<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class ApiKeyGrantRequest extends FormRequest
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
            'client_name' => ['required', 'string', 'min:2', 'max:128'],
            'scopes' => ['required', 'array', 'min:1'],
            'scopes.*' => ['string'],
            'ttl_seconds' => ['sometimes', 'nullable', 'integer', 'min:60', 'max:31536000'],
            'sdk_languages' => ['sometimes', 'nullable', 'array'],
            'sdk_languages.*' => ['string'],
            'registry_url' => ['sometimes', 'nullable', 'string', 'max:2048'],
            'candidate_contract' => ['sometimes', 'nullable', 'array'],
            'force_degraded' => ['sometimes', 'boolean'],
        ];
    }
}
