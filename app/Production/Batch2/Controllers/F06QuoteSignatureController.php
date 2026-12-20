<?php

declare(strict_types=1);

namespace App\Production\Batch2\Controllers;

use App\Production\Batch1\Controllers\AbstractProdFeatureController;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch2\Services\F06QuoteSignatureService;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseAuthGuard;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * R20-F06 Dedicated REST Controller.
 * Mounted on /api/v2/invoise_rj/quote-signature AND /api/v2/invoise_rj/quote-to-r33-signature-to-invoice.
 */
final class F06QuoteSignatureController extends AbstractProdFeatureController
{
    public function __construct(
        InvoiseAuthGuard $authGuard,
        private readonly F06QuoteSignatureService $service,
    ) {
        parent::__construct($authGuard);
    }

    public function execute(Request $request): JsonResponse
    {
        $principal = $this->requirePrincipal($request, ['billing:write', 'admin']);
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
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'admin']);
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
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'admin']);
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
        $principal = $this->requirePrincipal($request, ['billing:write', 'admin']);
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
        $principal = $this->requirePrincipal($request, ['billing:write', 'admin']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return $principal;
        }

        try {
            return $this->jsonNoStore(['data' => $this->service->delete($principal, $id)], 200);
        } catch (ProdFeatureException $e) {
            return $this->handleException($e, $request);
        }
    }

    public function stream(Request $request, string $id): Response
    {
        $principal = $this->requirePrincipal($request, ['billing:read', 'billing:write', 'admin']);
        if (! $principal instanceof AuthenticatedPrincipal) {
            return new Response((string) $principal->getContent(), $principal->getStatusCode(), [
                'Content-Type' => 'application/json',
                'Cache-Control' => 'no-store',
            ]);
        }

        try {
            $sse = $this->service->buildSseProgressStream($principal, $id);

            return new Response($sse, 200, [
                'Content-Type' => 'text/event-stream',
                'Cache-Control' => 'no-store',
                'X-Accel-Buffering' => 'no',
            ]);
        } catch (ProdFeatureException $e) {
            $err = $this->handleException($e, $request);

            return new Response((string) $err->getContent(), $err->getStatusCode(), [
                'Content-Type' => 'application/json',
                'Cache-Control' => 'no-store',
            ]);
        }
    }
}
