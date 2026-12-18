<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\HybridSearchRequest;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Search\Meili\DomainException;
use Search\Meili\R24HybridLexicalVectorSearchAdapterService;
use Search\Meili\TenantAuthorizer;

final class R24HybridSearchController extends Controller
{
    private R24HybridLexicalVectorSearchAdapterService $service;
    private TenantAuthorizer $authorizer;

    public function __construct(
        R24HybridLexicalVectorSearchAdapterService $service,
        TenantAuthorizer $authorizer
    ) {
        $this->service = $service;
        $this->authorizer = $authorizer;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function query(HybridSearchRequest $request): JsonResponse
    {
        $tenantId = $this->headerString($request, 'X-Tenant-Id');
        $scopes = $this->authorizer->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));
        $idempotencyKey = $this->headerString($request, 'Idempotency-Key');

        /** @var array<string, mixed> $payload */
        $payload = $request->validated();

        try {
            $response = $this->service->hybridSearch($tenantId, $scopes, $idempotencyKey, $payload);
            $httpStatus = is_int($response['http_status'] ?? null) ? $response['http_status'] : 201;

            return response()->json($response, $httpStatus);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        $tenantId = $this->headerString($request, 'X-Tenant-Id');
        $scopes = $this->authorizer->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

        try {
            $record = $this->service->getById($tenantId, $scopes, $id);

            return response()->json($record, 200);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    private function headerString(Request $request, string $name): string
    {
        $value = $request->header($name);

        return is_string($value) ? $value : '';
    }
}
