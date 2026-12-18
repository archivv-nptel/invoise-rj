<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use Api\Mcp\CapabilityTokenVerifier;
use Api\Mcp\DomainException;
use Api\Mcp\TypedMcpServerToolSchemaContractSchema;
use Api\Mcp\TypedMcpServerToolSchemaContractService;
use App\Http\Requests\McpToolApprovalRequest;
use App\Http\Requests\McpToolInvokeRequest;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class TypedMcpServerController extends Controller
{
    private TypedMcpServerToolSchemaContractService $service;

    private CapabilityTokenVerifier $tokenVerifier;

    public function __construct(
        TypedMcpServerToolSchemaContractService $service,
        CapabilityTokenVerifier $tokenVerifier
    ) {
        $this->service = $service;
        $this->tokenVerifier = $tokenVerifier;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function invoke(McpToolInvokeRequest $request): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->tokenVerifier->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));
            $idempotencyKey = $this->headerString($request, 'Idempotency-Key');

            /** @var array<string, mixed> $validated */
            $validated = $request->validated();

            $result = $this->service->invokeTool(
                $tenantId,
                $scopes,
                $idempotencyKey,
                $validated
            );

            return response()->json($result['data'], $result['http_status']);
        } catch (DomainException $e) {
            return $this->errorResponse($e);
        }
    }

    public function approve(McpToolApprovalRequest $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->tokenVerifier->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            /** @var array<string, mixed> $validated */
            $validated = $request->validated();

            $result = $this->service->approveInvocation(
                $tenantId,
                $scopes,
                $id,
                $validated
            );

            return response()->json($result['data'], $result['http_status']);
        } catch (DomainException $e) {
            return $this->errorResponse($e);
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->tokenVerifier->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            $result = $this->service->getById($tenantId, $scopes, $id);

            return response()->json($result['data'], $result['http_status']);
        } catch (DomainException $e) {
            return $this->errorResponse($e);
        }
    }

    private function headerString(Request $request, string $name): string
    {
        $value = $request->header($name);

        if (is_string($value)) {
            return trim($value);
        }

        if (is_array($value) && isset($value[0]) && is_string($value[0])) {
            return trim($value[0]);
        }

        return '';
    }

    private function errorResponse(DomainException $exception): JsonResponse
    {
        return response()->json([
            'error' => [
                'code' => $exception->errorCode(),
                'message' => $exception->getMessage(),
                'details' => $exception->details(),
            ],
            'contract' => TypedMcpServerToolSchemaContractSchema::CONTRACT_ID,
            'contract_version' => TypedMcpServerToolSchemaContractSchema::CONTRACT_NAME,
        ], $exception->httpStatus());
    }
}
