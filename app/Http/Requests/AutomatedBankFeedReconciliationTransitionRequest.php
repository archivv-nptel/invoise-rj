<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class AutomatedBankFeedReconciliationTransitionRequest extends FormRequest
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
            'target_status' => ['required', 'string', 'max:48'],
            'reason' => ['sometimes', 'nullable', 'string', 'max:500'],
            'correlation_id' => ['sometimes', 'nullable', 'string', 'max:128'],
        ];
    }
}
