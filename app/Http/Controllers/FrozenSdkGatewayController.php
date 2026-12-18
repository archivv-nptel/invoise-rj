<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\ApiKeyGrantRequest;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Sdk\V1\DomainException;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksService;
use Sdk\V1\TenantAuthorizer;

class FrozenSdkGatewayController extends BaseController
{
    private FrozenV10OpenapiGrpcTypedClientSdksService $service;

    public function __construct(FrozenV10OpenapiGrpcTypedClientSdksService $service)
    {
        $this->service = $service;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function issueGrant(ApiKeyGrantRequest $request): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = TenantAuthorizer::parseScopes($this->headerString($request, 'X-Tenant-Scopes'));
            $idempotencyKey = $this->headerString($request, 'Idempotency-Key');

            /** @var array<string, mixed> $validated */
            $validated = $request->validated();

            $result = $this->service->issueGrant($tenantId, $scopes, $idempotencyKey, $validated);
            $status = isset($result['http_status']) && is_int($result['http_status']) ? $result['http_status'] : 201;

            return response()->json($result, $status);
        } catch (DomainException $exception) {
            return response()->json($exception->toArray(), $exception->getHttpStatus());
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = TenantAuthorizer::parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            $result = $this->service->getById($tenantId, $scopes, $id);
            $status = isset($result['http_status']) && is_int($result['http_status']) ? $result['http_status'] : 200;

            return response()->json($result, $status);
        } catch (DomainException $exception) {
            return response()->json($exception->toArray(), $exception->getHttpStatus());
        }
    }

    private function headerString(Request $request, string $name): ?string
    {
        $value = $request->header($name);

        return is_string($value) ? $value : null;
    }
}
