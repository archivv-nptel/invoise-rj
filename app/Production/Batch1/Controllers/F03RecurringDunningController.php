<?php

declare(strict_types=1);

namespace App\Production\Batch1\Controllers;

use App\Production\Batch1\Services\F03RecurringDunningService;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Production API controller for Feature R20-F03: Recurring Subscription & Usage Dunning.
 *
 * Enforces fail-closed RBAC via InvoiseAuthGuard:
 *  - Read endpoints (index, show): ['billing:read', 'billing:write', 'admin']
 *  - Mutating endpoints (execute, update, destroy): ['billing:write', 'admin']
 */
final class F03RecurringDunningController extends AbstractProdFeatureController
{
    /** @var array<int, string> */
    private const READ_ROLES = ['billing:read', 'billing:write', 'admin'];

    /** @var array<int, string> */
    private const WRITE_ROLES = ['billing:write', 'admin'];

    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F03RecurringDunningService $service,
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

            return $this->jsonNoStore([
                'data' => $outcome['record'],
                'meta' => [
                    'feature_id' => F03RecurringDunningService::FEATURE_ID,
                    'event_type' => F03RecurringDunningService::EVENT_TYPE,
                    'idempotent_replay' => $outcome['idempotent_replay'],
                ],
            ], $outcome['status_code']);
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
            $limitParam = $request->query('limit', '50');
            $limit = is_numeric($limitParam) ? (int) $limitParam : 50;
            $records = $this->service->list($principal, $limit);

            return $this->jsonNoStore([
                'data' => $records,
                'meta' => [
                    'feature_id' => F03RecurringDunningService::FEATURE_ID,
                    'count' => count($records),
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
            $record = $this->service->get($principal, $id);

            return $this->jsonNoStore([
                'data' => $record,
                'meta' => [
                    'feature_id' => F03RecurringDunningService::FEATURE_ID,
                ],
            ], 200);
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

            return $this->jsonNoStore([
                'data' => $updated,
                'meta' => [
                    'feature_id' => F03RecurringDunningService::FEATURE_ID,
                    'event_type' => F03RecurringDunningService::EVENT_TYPE,
                ],
            ], 200);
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

            return $this->jsonNoStore([
                'data' => $deleted,
                'meta' => [
                    'feature_id' => F03RecurringDunningService::FEATURE_ID,
                ],
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
