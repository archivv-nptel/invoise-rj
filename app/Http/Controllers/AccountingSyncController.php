<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\AccountingSyncExecuteRequest;
use App\Http\Requests\AccountingSyncTransitionRequest;
use Core\Accounting\AccountingSyncXeroQuickbooksTallyService;
use Core\Accounting\DomainException;
use Core\Accounting\TenantAuthorizer;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AccountingSyncController extends Controller
{
    private readonly AccountingSyncXeroQuickbooksTallyService $service;

    private readonly TenantAuthorizer $authorizer;

    public function __construct(
        AccountingSyncXeroQuickbooksTallyService $service,
        TenantAuthorizer $authorizer
    ) {
        $this->service = $service;
        $this->authorizer = $authorizer;
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function execute(AccountingSyncExecuteRequest $request): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->authorizer->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));
            $idempotencyKey = $this->headerString($request, 'Idempotency-Key');
            $correlationId = $this->headerString($request, 'X-Correlation-Id');

            /** @var array<string, mixed> $validated */
            $validated = $request->validated();

            $result = $this->service->execute(
                $tenantId,
                $scopes,
                $idempotencyKey,
                $validated,
                $correlationId
            );

            return response()->json([
                'replayed' => $result['replayed'],
                'data' => $result['data'],
            ], $result['http_status']);
        } catch (DomainException $e) {
            return response()->json($e->toProblemArray(), $e->httpStatus());
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->authorizer->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            $record = $this->service->getById($tenantId, $scopes, $id);

            return response()->json(['data' => $record], 200);
        } catch (DomainException $e) {
            return response()->json($e->toProblemArray(), $e->httpStatus());
        }
    }

    public function stream(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->authorizer->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            $progress = $this->service->streamProgress($tenantId, $scopes, $id);

            return response()->json(['data' => $progress], 200);
        } catch (DomainException $e) {
            return response()->json($e->toProblemArray(), $e->httpStatus());
        }
    }

    public function transition(AccountingSyncTransitionRequest $request, string $id): JsonResponse
    {
        try {
            $tenantId = $this->headerString($request, 'X-Tenant-Id');
            $scopes = $this->authorizer->parseScopes($this->headerString($request, 'X-Tenant-Scopes'));

            /** @var array<string, mixed> $validated */
            $validated = $request->validated();
            $targetStatus = (string) ($validated['target_status'] ?? '');
            $reason = isset($validated['reason']) && is_string($validated['reason']) ? $validated['reason'] : null;
            /** @var array<string, mixed> $metadata */
            $metadata = is_array($validated['metadata'] ?? null) ? $validated['metadata'] : [];

            $updated = $this->service->transition(
                $tenantId,
                $scopes,
                $id,
                $targetStatus,
                $reason,
                $metadata
            );

            return response()->json(['data' => $updated], 200);
        } catch (DomainException $e) {
            return response()->json($e->toProblemArray(), $e->httpStatus());
        }
    }

    private function headerString(Request $request, string $name): ?string
    {
        $value = $request->header($name);
        if (is_array($value)) {
            $first = $value[0] ?? null;

            return is_string($first) ? $first : null;
        }

        return is_string($value) ? $value : null;
    }
}
