<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

/**
 * Structural FormRequest for TS Billing & Metering state transition endpoint.
 * Fail-closed RBAC/ReBAC runs in the controller via TenantAuthorizer and
 * canonical `internal.core.v1` validation runs in TsBillingMeteringSidecarApiSchema.
 */
class TsBillingMeteringTransitionRequest extends FormRequest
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
