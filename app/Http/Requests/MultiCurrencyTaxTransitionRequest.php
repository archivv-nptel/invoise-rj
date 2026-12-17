<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

/**
 * Pass-through FormRequest for R20-F02 transition endpoint.
 *
 * Authorization and payload validation are delegated exclusively to
 * TenantAuthorizer and MultiCurrencyAutomatedTaxGstSchema.
 */
class MultiCurrencyTaxTransitionRequest extends FormRequest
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
        return [];
    }
}
