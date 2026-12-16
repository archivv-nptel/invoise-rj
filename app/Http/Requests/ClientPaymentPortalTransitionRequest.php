<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class ClientPaymentPortalTransitionRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * Defer structured 422 validation envelope handling to the controller.
     *
     * @return array<string, mixed>
     */
    public function rules(): array
    {
        return [];
    }
}
