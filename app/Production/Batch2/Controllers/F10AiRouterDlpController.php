<?php

declare(strict_types=1);

namespace App\Production\Batch2\Controllers;

use App\Production\Batch1\Controllers\AbstractProdFeatureController;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch2\Services\F10AiRouterDlpService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class F10AiRouterDlpController extends AbstractProdFeatureController
{
    /** @var array<int, string> */
    private const WRITE_ROLES = ['ai:write', 'billing:write', 'admin'];

    /** @var array<int, string> */
    private const READ_ROLES = ['ai:read', 'ai:write', 'billing:read', 'billing:write', 'admin'];

    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F10AiRouterDlpService $service,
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
            $out = $this->service->execute($principal, $idempotencyKey, $request->all());

            return $this->jsonNoStore([
                'feature_id' => 'R20-F10',
                'replayed' => $out['replayed'],
                'data' => $out['record'],
                'event' => $out['event'],
                'quota_units_consumed' => $this->service->consumedQuota($principal),
            ], $out['replayed'] ? 200 : 201);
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

        $limit = (int) $request->query('limit', '50');

        return $this->jsonNoStore([
            'feature_id' => 'R20-F10',
            'data' => $this->service->list($principal, $limit),
            'quota_units_consumed' => $this->service->consumedQuota($principal),
        ], 200);
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, self::READ_ROLES);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            return $this->jsonNoStore([
                'feature_id' => 'R20-F10',
                'data' => $this->service->get($principal, $id),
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
            $expectedVersion = $request->input('expected_version');
            if (! is_int($expectedVersion) || $expectedVersion < 1) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'expected_version integer >= 1 is required for optimistic locking.');
            }

            $record = $this->service->update($principal, $id, $expectedVersion, $request->all());

            return $this->jsonNoStore([
                'feature_id' => 'R20-F10',
                'data' => $record,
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
            $this->service->delete($principal, $id);

            return $this->jsonNoStore([
                'feature_id' => 'R20-F10',
                'deleted' => true,
                'quota_units_consumed' => $this->service->consumedQuota($principal),
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
