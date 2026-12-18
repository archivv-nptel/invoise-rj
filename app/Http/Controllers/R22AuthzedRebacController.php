<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\RebacCheckRequest;
use Auth\Rebac\DomainException;
use Auth\Rebac\R22AuthzedRebacTenantIsolationSchema;
use Auth\Rebac\R22AuthzedRebacTenantIsolationService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class R22AuthzedRebacController extends Controller
{
    private R22AuthzedRebacTenantIsolationService $service;

    public function __construct(R22AuthzedRebacTenantIsolationService $service)
    {
        $this->service = $service;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function check(RebacCheckRequest $request): JsonResponse
    {
        try {
            $tenantId = $this->extractHeader($request, 'X-Tenant-Id');
            $idempotencyKey = $this->extractHeader($request, 'Idempotency-Key');
            $scopes = $this->extractScopes($request);

            $result = $this->service->checkPermission(
                $tenantId,
                $idempotencyKey,
                $scopes,
                $request->validatedPayload(),
            );

            $status = isset($result['http_status']) && is_int($result['http_status'])
                ? $result['http_status']
                : 201;

            return response()->json($result, $status);
        } catch (DomainException $exception) {
            return $this->errorResponse($exception);
        }
    }

    public function replayOutbox(Request $request): JsonResponse
    {
        try {
            $tenantId = $this->extractHeader($request, 'X-Tenant-Id');
            $scopes = $this->extractScopes($request);
            $rawLimit = $request->input('limit', 50);
            $limit = is_numeric($rawLimit) ? (int) $rawLimit : 50;

            $result = $this->service->replayOutbox($tenantId, $scopes, $limit);

            return response()->json($result, 200);
        } catch (DomainException $exception) {
            return $this->errorResponse($exception);
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->extractHeader($request, 'X-Tenant-Id');
            $scopes = $this->extractScopes($request);

            $result = $this->service->getById($tenantId, $id, $scopes);

            return response()->json($result, 200);
        } catch (DomainException $exception) {
            return $this->errorResponse($exception);
        }
    }

    private function extractHeader(Request $request, string $name): string
    {
        $value = $request->header($name);

        return is_string($value) ? trim($value) : '';
    }

    /**
     * @return list<string>
     */
    private function extractScopes(Request $request): array
    {
        $raw = $this->extractHeader($request, 'X-Tenant-Scopes');
        if ($raw === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($parts)) {
            return [];
        }

        $scopes = [];
        foreach ($parts as $part) {
            $scopes[] = trim($part);
        }

        return $scopes;
    }

    private function errorResponse(DomainException $exception): JsonResponse
    {
        return response()->json([
            'error_code' => $exception->errorCode(),
            'message' => $exception->getMessage(),
            'context' => $exception->context(),
            'contract' => R22AuthzedRebacTenantIsolationSchema::CONTRACT_ID,
        ], $exception->httpStatus());
    }
}
