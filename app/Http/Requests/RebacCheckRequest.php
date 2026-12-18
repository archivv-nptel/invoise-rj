<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class RebacCheckRequest extends FormRequest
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
            'subject' => ['required_without:tuple', 'string', 'max:256'],
            'relation' => ['required_without:tuple', 'string', 'max:64'],
            'object' => ['required_without:tuple', 'string', 'max:256'],
            'tuple' => ['nullable', 'string', 'max:512'],
            'context' => ['nullable', 'array'],
            'consistency_token' => ['nullable', 'string', 'max:128'],
            'simulate_upstream_failure' => ['nullable', 'boolean'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function validatedPayload(): array
    {
        $validated = $this->validated();
        $result = [];

        foreach ($validated as $key => $value) {
            $result[(string) $key] = $value;
        }

        return $result;
    }
}
