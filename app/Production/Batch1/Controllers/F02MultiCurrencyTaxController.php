<?php

declare(strict_types=1);

namespace App\Production\Batch1\Controllers;

use App\Production\Batch1\Services\F02MultiCurrencyTaxService;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * R20-F02 API Controller: Multi-Currency FX & Automated Tax/GST/VAT.
 *
 * Enforces fail-closed InvoiseAuthGuard RBAC:
 *  - Read endpoints (index, show): ['billing:read', 'billing:write', 'admin']
 *  - Mutating endpoints (execute, update, destroy): ['billing:write', 'admin']
 */
final class F02MultiCurrencyTaxController extends AbstractProdFeatureController
{
    /** @var array<int, string> */
    private const READ_ROLES = ['billing:read', 'billing:write', 'admin'];

    /** @var array<int, string> */
    private const WRITE_ROLES = ['billing:write', 'admin'];

    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F02MultiCurrencyTaxService $service,
    ) {
        parent::__construct($authGuard);
    }

    public function execute(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $idempotencyKey = $this->resolveIdempotencyKey($request);
            $outcome = $this->service->execute($principal, $request->all(), $idempotencyKey);
            $statusCode = $outcome['replayed'] ? 200 : 201;

            return $this->jsonNoStore([
                'data' => $outcome['record'],
                'replayed' => $outcome['replayed'],
                'quota_units_consumed' => $outcome['quota_units_consumed'],
            ], $statusCode);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function index(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $rawLimit = $request->query('limit', '50');
            $limit = is_numeric($rawLimit) ? (int) $rawLimit : 50;
            $listing = $this->service->list($principal, $limit);

            return $this->jsonNoStore([
                'data' => $listing['items'],
                'meta' => [
                    'count' => $listing['count'],
                    'quota_units_consumed' => $listing['quota_units_consumed'],
                ],
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $record = $this->service->show($principal, $id);

            return $this->jsonNoStore(['data' => $record], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function update(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $updated = $this->service->update($principal, $id, $request->all());

            return $this->jsonNoStore(['data' => $updated], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function destroy(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $deleted = $this->service->delete($principal, $id);

            return $this->jsonNoStore(['data' => $deleted], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
