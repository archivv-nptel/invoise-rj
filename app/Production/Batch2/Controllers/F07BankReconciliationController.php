<?php

declare(strict_types=1);

namespace App\Production\Batch2\Controllers;

use App\Production\Batch1\Controllers\AbstractProdFeatureController;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch2\Services\F07BankReconciliationService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

final class F07BankReconciliationController extends AbstractProdFeatureController
{
    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F07BankReconciliationService $service,
    ) {
        parent::__construct($authGuard);
    }

    public function execute(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'reconciliation:write', 'admin']);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $idempotencyKey = $this->resolveIdempotencyKey($request);
            $payload = $request->all();
            $headerSig = $request->headers->get('X-Webhook-Signature');
            if (is_string($headerSig) && ! array_key_exists('webhook_signature', $payload)) {
                $payload['webhook_signature'] = $headerSig;
            }

            $out = $this->service->execute($principal, $idempotencyKey, $payload);

            return $this->jsonNoStore([
                'feature_id' => 'R20-F07',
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
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'reconciliation:read', 'reconciliation:write', 'admin']);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        $limit = (int) $request->query('limit', '50');

        return $this->jsonNoStore([
            'feature_id' => 'R20-F07',
            'data' => $this->service->list($principal, $limit),
            'quota_units_consumed' => $this->service->consumedQuota($principal),
        ], 200);
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'reconciliation:read', 'reconciliation:write', 'admin']);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            return $this->jsonNoStore([
                'feature_id' => 'R20-F07',
                'data' => $this->service->get($principal, $id),
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function update(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'reconciliation:write', 'admin']);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $expectedVersion = $request->input('expected_version');
            if (! is_int($expectedVersion) || $expectedVersion < 1) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'expected_version integer >= 1 is required for optimistic locking.');
            }

            $payload = $request->all();
            $headerSig = $request->headers->get('X-Webhook-Signature');
            if (is_string($headerSig) && ! array_key_exists('webhook_signature', $payload)) {
                $payload['webhook_signature'] = $headerSig;
            }

            $record = $this->service->update($principal, $id, $expectedVersion, $payload);

            return $this->jsonNoStore([
                'feature_id' => 'R20-F07',
                'data' => $record,
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function destroy(Request $request, string $id): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'reconciliation:write', 'admin']);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $this->service->delete($principal, $id);

            return $this->jsonNoStore([
                'feature_id' => 'R20-F07',
                'deleted' => true,
                'quota_units_consumed' => $this->service->consumedQuota($principal),
            ], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function stream(Request $request, string $id): Response
    {
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'reconciliation:read', 'reconciliation:write', 'admin']);
        if ($principal instanceof JsonResponse) {
            return $principal;
        }

        try {
            $frames = $this->service->buildSseFrames($principal, $id);

            return new StreamedResponse(static function () use ($frames): void {
                foreach ($frames as $frame) {
                    echo $frame;
                }
            }, 200, [
                'Content-Type' => 'text/event-stream',
                'Cache-Control' => 'no-store',
                'X-Accel-Buffering' => 'no',
            ]);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }
}
