<?php

declare(strict_types=1);

namespace App\Production\Batch1\Controllers;

use App\Production\Batch1\Services\F05ClientPaymentPortalService;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * R20-F05: Client Self-Service Payment Portals HTTP controller.
 *
 * Fail-closed RBAC + tenant-isolation boundary delegating to F05ClientPaymentPortalService.
 */
final class F05ClientPaymentPortalController extends AbstractProdFeatureController
{
    /** @var array<int, string> */
    private const READ_ROLES = ['portal:read', 'billing:read', 'billing:write', 'admin'];

    /** @var array<int, string> */
    private const WRITE_ROLES = ['portal:write', 'billing:write', 'admin'];

    public function __construct(
        InvoiseAuthGuard $authGuard = new InvoiseAuthGuard(),
        private readonly F05ClientPaymentPortalService $service = new F05ClientPaymentPortalService(),
    ) {
        parent::__construct($authGuard);
    }

    /**
     * POST: Create or idempotently replay a client self-service payment portal (201 new, 200 replay).
     */
    public function execute(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $idempotencyKey = $this->resolveIdempotencyKey($request);
            $outcome = $this->service->execute($principal, $idempotencyKey, $request->all());

            return $this->jsonNoStore($outcome['response'], $outcome['status_code']);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    /**
     * GET: List active client self-service payment portals for the authenticated tenant.
     */
    public function index(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $limitParam = $request->query('limit', '50');
            $limit = is_numeric($limitParam) ? (int) $limitParam : 50;

            return $this->jsonNoStore($this->service->listPortals($principal, $limit), 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    /**
     * GET: Show a single active client self-service payment portal scoped to the authenticated tenant.
     */
    public function show(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            return $this->jsonNoStore($this->service->getPortal($principal, $id), 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    /**
     * PUT/PATCH: Optimistic-locked portal update (requires expected_version -> 409 on stale).
     */
    public function update(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $rawVersion = $request->input('expected_version');
            if (! is_int($rawVersion) && ! (is_string($rawVersion) && ctype_digit($rawVersion))) {
                throw new ProdFeatureException(
                    400,
                    'MISSING_EXPECTED_VERSION',
                    'Integer expected_version is required for optimistic-locked updates.',
                    retryable: false,
                );
            }

            $expectedVersion = (int) $rawVersion;
            if ($expectedVersion < 1) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_EXPECTED_VERSION',
                    'expected_version must be >= 1.',
                    retryable: false,
                );
            }

            $updated = $this->service->updatePortal($principal, $id, $expectedVersion, $request->all());

            return $this->jsonNoStore($updated, 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    /**
     * DELETE: Soft-deletes portal trace only while preserving immutable quota ledger and blocking resurrection.
     */
    public function destroy(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            return $this->jsonNoStore($this->service->deletePortal($principal, $id), 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
