<?php

declare(strict_types=1);

namespace App\Production\Batch1\Controllers;

use App\Production\Batch1\Services\F04CrmDealSyncService;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * R20-F04 (R26 CRM Deal-to-Invoice Auto-Sync) fail-closed production API controller.
 *
 * Enforces:
 *  - InvoiseAuthGuard server-side authentication & tenant isolation
 *  - RBAC roles:
 *      Read:     ['crm:read', 'billing:read', 'billing:write', 'admin']
 *      Mutating: ['crm:write', 'billing:write', 'admin']
 *  - Cache-Control: no-store on all responses
 *  - SES-2 structured error envelopes with correlation IDs
 */
final class F04CrmDealSyncController extends AbstractProdFeatureController
{
    /** @var array<int, string> */
    private const READ_ROLES = ['crm:read', 'billing:read', 'billing:write', 'admin'];

    /** @var array<int, string> */
    private const WRITE_ROLES = ['crm:write', 'billing:write', 'admin'];

    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F04CrmDealSyncService $service,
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
            /** @var array<string, mixed> $payload */
            $payload = $request->all();
            $rawBody = $request->getContent();
            $headerSignature = $request->headers->get('X-Webhook-Signature');

            $outcome = $this->service->execute(
                principal: $principal,
                payload: $payload,
                idempotencyKey: $idempotencyKey,
                rawWebhookBody: $rawBody,
                headerSignature: is_string($headerSignature) ? $headerSignature : null,
            );

            $statusCode = $outcome['idempotent_replay'] ? 200 : 201;

            return $this->jsonNoStore([
                'feature_id' => F04CrmDealSyncService::FEATURE_ID,
                'idempotent_replay' => $outcome['idempotent_replay'],
                'data' => $outcome['record'],
                'event' => $outcome['event'],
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
            $outcome = $this->service->list($principal, $limit);

            return $this->jsonNoStore([
                'feature_id' => F04CrmDealSyncService::FEATURE_ID,
                'data' => $outcome['items'],
                'count' => count($outcome['items']),
                'quota_units_consumed' => $outcome['quota_units_consumed'],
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
                'feature_id' => F04CrmDealSyncService::FEATURE_ID,
                'data' => $record,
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
            /** @var array<string, mixed> $payload */
            $payload = $request->all();
            $rawBody = $request->getContent();
            $headerSignature = $request->headers->get('X-Webhook-Signature');

            $outcome = $this->service->update(
                principal: $principal,
                id: $id,
                payload: $payload,
                rawWebhookBody: $rawBody,
                headerSignature: is_string($headerSignature) ? $headerSignature : null,
            );

            return $this->jsonNoStore([
                'feature_id' => F04CrmDealSyncService::FEATURE_ID,
                'data' => $outcome['record'],
                'event' => $outcome['event'],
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
            $outcome = $this->service->delete($principal, $id);

            return $this->jsonNoStore([
                'feature_id' => F04CrmDealSyncService::FEATURE_ID,
                'data' => $outcome,
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
