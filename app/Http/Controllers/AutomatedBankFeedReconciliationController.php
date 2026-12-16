<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\AutomatedBankFeedReconciliationExecuteRequest;
use App\Http\Requests\AutomatedBankFeedReconciliationTransitionRequest;
use Core\Automated\AutomatedBankFeedReconciliationService;
use Core\Automated\DomainException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AutomatedBankFeedReconciliationController extends Controller
{
    public function __construct(
        private readonly AutomatedBankFeedReconciliationService $service
    ) {
    }

    public function healthz(): JsonResponse
    {
        return response()->json($this->service->healthz(), 200);
    }

    public function execute(AutomatedBankFeedReconciliationExecuteRequest $request): JsonResponse
    {
        try {
            $tenantId = trim((string) $request->header('X-Tenant-Id', ''));
            $idempotencyKey = trim((string) $request->header('Idempotency-Key', ''));
            $scopes = $this->parseScopes((string) $request->header('X-Tenant-Scopes', ''));

            if ($tenantId === '') {
                throw DomainException::validation('Missing required X-Tenant-Id header.');
            }
            if ($idempotencyKey === '') {
                throw DomainException::validation('Missing required Idempotency-Key header.');
            }

            $payload = $request->validated();
            $correlationId = trim((string) $request->header('X-Correlation-Id', ''));
            if ($correlationId !== '' && empty($payload['correlation_id'])) {
                $payload['correlation_id'] = $correlationId;
            }

            $result = $this->service->execute($tenantId, $idempotencyKey, $payload, $scopes);
            $statusCode = (int) ($result['status_code'] ?? 201);

            return response()->json($result, $statusCode);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    public function schedule(Request $request): JsonResponse
    {
        try {
            $tenantId = trim((string) $request->header('X-Tenant-Id', ''));
            $idempotencyKey = trim((string) $request->header('Idempotency-Key', ''));
            $scopes = $this->parseScopes((string) $request->header('X-Tenant-Scopes', ''));

            if ($tenantId === '') {
                throw DomainException::validation('Missing required X-Tenant-Id header.');
            }
            if ($idempotencyKey === '') {
                throw DomainException::validation('Missing required Idempotency-Key header.');
            }

            $result = $this->service->schedule($tenantId, $idempotencyKey, $request->all(), $scopes);
            $statusCode = !empty($result['deduplicated']) ? 200 : 201;

            return response()->json($result, $statusCode);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    public function dispatchQueue(Request $request): JsonResponse
    {
        try {
            $tenantId = trim((string) $request->header('X-Tenant-Id', ''));
            $scopes = $this->parseScopes((string) $request->header('X-Tenant-Scopes', ''));

            if ($tenantId === '') {
                throw DomainException::validation('Missing required X-Tenant-Id header.');
            }

            $result = $this->service->dispatch($tenantId, $request->all(), $scopes);

            return response()->json($result, 200);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    public function show(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = trim((string) $request->header('X-Tenant-Id', ''));
            $scopes = $this->parseScopes((string) $request->header('X-Tenant-Scopes', ''));

            if ($tenantId === '') {
                throw DomainException::validation('Missing required X-Tenant-Id header.');
            }

            $result = $this->service->getById($tenantId, $id, $scopes);

            return response()->json($result, 200);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    public function stream(Request $request, string $id): JsonResponse
    {
        try {
            $tenantId = trim((string) $request->header('X-Tenant-Id', ''));
            $scopes = $this->parseScopes((string) $request->header('X-Tenant-Scopes', ''));

            if ($tenantId === '') {
                throw DomainException::validation('Missing required X-Tenant-Id header.');
            }

            $chunks = $this->service->streamProgress($tenantId, $id, $scopes);

            return response()->json([
                'record_id' => $id,
                'tenant_id' => $tenantId,
                'stream_protocol' => 'sse-v1',
                'chunks' => $chunks,
            ], 200);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    public function transition(AutomatedBankFeedReconciliationTransitionRequest $request, string $id): JsonResponse
    {
        try {
            $tenantId = trim((string) $request->header('X-Tenant-Id', ''));
            $scopes = $this->parseScopes((string) $request->header('X-Tenant-Scopes', ''));

            if ($tenantId === '') {
                throw DomainException::validation('Missing required X-Tenant-Id header.');
            }

            $result = $this->service->transition($tenantId, $id, $request->validated(), $scopes);

            return response()->json($result, 200);
        } catch (DomainException $e) {
            return response()->json($e->toArray(), $e->httpStatus());
        }
    }

    /**
     * @return list<string>
     */
    private function parseScopes(string $header): array
    {
        if (trim($header) === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', trim($header)) ?: [];

        return array_values(array_filter(array_map('trim', $parts), static fn (string $s): bool => $s !== ''));
    }
}
