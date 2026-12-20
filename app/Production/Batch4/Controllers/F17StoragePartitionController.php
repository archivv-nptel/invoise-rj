<?php

declare(strict_types=1);

namespace App\Production\Batch4\Controllers;

use App\Production\Batch1\Controllers\AbstractProdFeatureController;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch4\Services\F17StoragePartitionService;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * R20-F17 Dedicated REST Controller.
 * Mounted on /api/v2/invoise_rj/storage-partitions AND /api/v2/invoise_rj/postgres-object-store-partitioning-backup.
 */
final class F17StoragePartitionController extends AbstractProdFeatureController
{
    /** @var array<int, string> */
    private const WRITE_ROLES = ['storage:write', 'billing:write', 'operator', 'developer', 'admin'];

    /** @var array<int, string> */
    private const READ_ROLES = ['storage:read', 'storage:write', 'billing:read', 'billing:write', 'viewer', 'operator', 'developer', 'admin'];

    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F17StoragePartitionService $service,
    ) {
        parent::__construct($authGuard);
    }

    public function execute(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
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
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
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
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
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
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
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
        $principal = $this->requirePrincipal($request, self::WRITE_ROLES);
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
