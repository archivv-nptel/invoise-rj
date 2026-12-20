<?php

declare(strict_types=1);

namespace App\Production\Batch4\Controllers;

use App\Production\Batch1\Controllers\AbstractProdFeatureController;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch4\Services\F20UsageBillingService;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * R20-F20 Dedicated REST Controller.
 * Mounted on /api/v2/invoise_rj/usage-billing AND /api/v2/invoise_rj/stripe-usage-metering-self-serve-billing.
 */
final class F20UsageBillingController extends AbstractProdFeatureController
{
    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F20UsageBillingService $service,
    ) {
        parent::__construct($authGuard);
    }

    public function execute(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'billing_admin', 'admin']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return $principal;
        }

        try {
            $idempotencyKey = $this->resolveIdempotencyKey($request);
            $result = $this->service->execute($principal, $idempotencyKey, $request->all());

            return $this->jsonNoStore([
                'data' => $result['record'],
                'event' => $result['event'],
                'replayed' => $result['replayed'],
            ], $result['replayed'] ? 200 : 201);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function index(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'billing_admin', 'admin', 'viewer']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return $principal;
        }

        try {
            $limit = (int) $request->query('limit', '50');
            $records = $this->service->list($principal, $limit);

            return $this->jsonNoStore(['data' => $records, 'count' => count($records)], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'billing_admin', 'admin', 'viewer']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return $principal;
        }

        try {
            return $this->jsonNoStore(['data' => $this->service->get($principal, $id)], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function update(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'billing_admin', 'admin']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return $principal;
        }

        try {
            $expectedVersion = $request->input('expected_version');
            if (! is_numeric($expectedVersion) || (int) $expectedVersion < 1) {
                throw new ProdFeatureException(
                    400,
                    'MISSING_EXPECTED_VERSION',
                    'expected_version (>= 1) is required for optimistic locking.',
                    retryable: false,
                );
            }

            $result = $this->service->update($principal, $id, (int) $expectedVersion, $request->all());

            return $this->jsonNoStore([
                'data' => $result['record'],
                'event' => $result['event'],
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function destroy(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'billing_admin', 'admin']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return $principal;
        }

        try {
            return $this->jsonNoStore(['data' => $this->service->delete($principal, $id)], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
