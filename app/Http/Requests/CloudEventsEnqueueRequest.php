<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class CloudEventsEnqueueRequest extends FormRequest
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
            'workflow_key' => ['required', 'string', 'min:2', 'max:128'],
            'subject' => ['required', 'string', 'min:1', 'max:255'],
            'data' => ['required', 'array'],
            'target_url' => ['sometimes', 'nullable', 'string', 'max:2048'],
            'max_attempts' => ['sometimes', 'integer', 'min:1', 'max:10'],
        ];
    }
}
