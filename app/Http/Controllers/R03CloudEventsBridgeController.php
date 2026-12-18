<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\CloudEventsEnqueueRequest;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller as BaseController;
use Integrations\N8n\DomainException;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeService;
use Integrations\N8n\TenantAuthorizer;

class R03CloudEventsBridgeController extends BaseController
{
    private R03CloudEventsDurableWorkflowBridgeService $service;

    public function __construct(R03CloudEventsDurableWorkflowBridgeService $service)
    {
        $this->service = $service;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function enqueue(CloudEventsEnqueueRequest $request): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = TenantAuthorizer::parseScopes($this->headerString($request, 'X-Tenant-Scopes'));
            $idempotencyKey = $this->headerString($request, 'Idempotency-Key');

            /** @var array<string, mixed> $validated */
            $validated = $request->validated();

            $result = $this->service->enqueueEvent($tenantId, $scopes, $idempotencyKey, $validated);
            $status = isset($result['http_status']) && is_int($result['http_status']) ? $result['http_status'] : 201;

            return response()->json($result, $status);
        } catch (DomainException $exception) {
            return response()->json($exception->toArray(), $exception->getHttpStatus());
        }
    }

    public function poll(Request $request): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = TenantAuthorizer::parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            /** @var array<string, mixed> $input */
            $input = $request->all();

            $result = $this->service->pollOutbox($tenantId, $scopes, $input);
            $status = isset($result['http_status']) && is_int($result['http_status']) ? $result['http_status'] : 200;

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
