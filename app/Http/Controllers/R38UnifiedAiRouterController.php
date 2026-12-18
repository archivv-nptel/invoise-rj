<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use Ai\Router\DomainException;
use Ai\Router\R38UnifiedAiRouterDlpGuardrailsService;
use Ai\Router\TenantAuthorizer;
use App\Http\Requests\AiRouterRouteRequest;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class R38UnifiedAiRouterController
{
    private R38UnifiedAiRouterDlpGuardrailsService $service;

    private TenantAuthorizer $authorizer;

    public function __construct(
        R38UnifiedAiRouterDlpGuardrailsService $service,
        TenantAuthorizer $authorizer
    ) {
        $this->service = $service;
        $this->authorizer = $authorizer;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function route(AiRouterRouteRequest $request): JsonResponse
    {
        $rawTenantId = $request->header('X-Tenant-Id');
        $rawScopes = $request->header('X-Tenant-Scopes');
        $rawIdempotencyKey = $request->header('Idempotency-Key');

        $tenantId = is_string($rawTenantId) ? $rawTenantId : null;
        $scopes = $this->authorizer->parseScopes(is_string($rawScopes) ? $rawScopes : null);
        $idempotencyKey = is_string($rawIdempotencyKey) ? $rawIdempotencyKey : null;

        /** @var array<string, mixed> $payload */
        $payload = $request->validated();

        try {
            $result = $this->service->routeCompletion($tenantId, $scopes, $idempotencyKey, $payload);

            return response()->json($result['data'], $result['http_status']);
        } catch (DomainException $e) {
            return response()->json($e->toErrorPayload(), $e->getHttpStatus());
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $rawTenantId = $request->header('X-Tenant-Id');
        $rawScopes = $request->header('X-Tenant-Scopes');

        $tenantId = is_string($rawTenantId) ? $rawTenantId : null;
        $scopes = $this->authorizer->parseScopes(is_string($rawScopes) ? $rawScopes : null);

        try {
            $trace = $this->service->getById($tenantId, $scopes, $id);

            return response()->json($trace, 200);
        } catch (DomainException $e) {
            return response()->json($e->toErrorPayload(), $e->getHttpStatus());
        }
    }
}
