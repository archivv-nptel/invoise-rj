<?php

declare(strict_types=1);

namespace App\Production\Batch1\Controllers;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Shared fail-closed base controller for Batch 1 production API endpoints.
 * Enforces InvoiseAuthGuard, Cache-Control: no-store, and SES-2 error envelopes.
 */
abstract class AbstractProdFeatureController
{
    public function __construct(
        protected readonly InvoiseAuthGuard $authGuard,
    ) {
    }

    /**
     * @param  array<int, string>  $requiredRoles
     * @return AuthenticatedPrincipal|JsonResponse
     */
    protected function requirePrincipal(Request $request, array $requiredRoles): AuthenticatedPrincipal|JsonResponse
    {
        $existing = $request->attributes->get('invoise_principal');
        if ($existing instanceof AuthenticatedPrincipal) {
            if (! $existing->hasAnyRole($requiredRoles)) {
                return $this->jsonNoStore([
                    'error' => [
                        'code' => 'FORBIDDEN_ROLE',
                        'message' => 'Authenticated principal lacks required role.',
                        'retryable' => false,
                    ],
                ], 403);
            }

            return $existing;
        }

        $bodyTenant = $request->input('tenant_id');
        $requestedTenant = is_string($bodyTenant) ? $bodyTenant : null;

        $auth = $this->authGuard->authenticate($request, $requiredRoles, $requestedTenant);
        if (! $auth->authenticated || $auth->principal === null) {
            return $this->jsonNoStore($auth->toErrorPayload(), $auth->statusCode);
        }

        return $auth->principal;
    }

    /**
     * @param  array<string, mixed>  $data
     */
    protected function jsonNoStore(array $data, int $status = 200): JsonResponse
    {
        return new JsonResponse($data, $status, ['Cache-Control' => 'no-store']);
    }

    protected function handleException(ProdFeatureException $e, Request $request): JsonResponse
    {
        $corr = $request->headers->get('X-Correlation-Id');
        $correlationId = is_string($corr) && trim($corr) !== '' ? trim($corr) : 'corr_' . bin2hex(random_bytes(8));

        return $this->jsonNoStore($e->toResponsePayload($correlationId), $e->statusCode);
    }

    protected function resolveIdempotencyKey(Request $request): string
    {
        $headerKey = $request->headers->get('Idempotency-Key');
        if (is_string($headerKey) && trim($headerKey) !== '') {
            return trim($headerKey);
        }

        $bodyKey = $request->input('idempotency_key');
        if (is_string($bodyKey) && trim($bodyKey) !== '') {
            return trim($bodyKey);
        }

        throw new ProdFeatureException(
            400,
            'MISSING_IDEMPOTENCY_KEY',
            'Idempotency-Key header or idempotency_key payload field is required.',
            retryable: false,
        );
    }
}
