<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\ClientPaymentPortalExecuteRequest;
use App\Http\Requests\ClientPaymentPortalTransitionRequest;
use App\Models\ClientPaymentPortalState;
use App\Repositories\ClientPaymentPortalStateRepository;
use Core\Client\ClientSelfServicePaymentPortalsAdapter;
use Core\Client\ClientSelfServicePaymentPortalsService;
use Core\Client\DomainException;
use Core\Client\TenantAuthorizer;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\Exception\HttpException;

class ClientPaymentPortalController extends Controller
{
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const FEATURE_ID = 'R20-F05';
    private const CANONICAL_OWNER = 'R20';
    private const EVENT_TYPE = 'com.meridian.r20.client_self_service_payment_portals.v1';

    public function __construct(
        private readonly ClientSelfServicePaymentPortalsService $service,
        private readonly TenantAuthorizer $authorizer,
        private readonly ClientPaymentPortalStateRepository $repository,
        private readonly ClientSelfServicePaymentPortalsAdapter $adapter
    ) {
    }

    public function healthz(Request $request): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);

        return response()->json([
            'status' => 'ok',
            'schema_version' => self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'mode' => (string) config('client_payment_portal.mode', 'standalone_l1'),
            'correlation_id' => $correlationId,
            'timestamp' => now()->toIso8601String(),
        ], 200);
    }

    public function execute(ClientPaymentPortalExecuteRequest $request): JsonResponse
    {
        $rawCorr = $request->header('X-Correlation-Id');
        if (is_string($rawCorr) && (strlen($rawCorr) > 128 || preg_match('/[\r\n\0]/', $rawCorr) === 1)) {
            return $this->errorResponse(422, 'INVALID_CORRELATION_ID', 'X-Correlation-Id header is invalid or exceeds 128 characters.', 'corr_' . Str::uuid()->toString());
        }
        $rawTenant = $request->header('X-Tenant-Id');
        if (is_string($rawTenant) && (strlen($rawTenant) > 128 || preg_match('/[\r\n\0]/', $rawTenant) === 1)) {
            return $this->errorResponse(422, 'INVALID_TENANT_ID', 'X-Tenant-Id header is invalid or exceeds 128 characters.', $this->resolveCorrelationId($request));
        }
        $correlationId = $this->resolveCorrelationId($request);
        $tenantId = $this->resolveTenantId($request);
        $actorRole = $this->resolveActorRole($request);
        $zedToken = $this->resolveZedToken($request);

        try {
            $this->authorizer->authorize('execute', $tenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $idempotencyKey = $this->resolveIdempotencyKey($request);
        if ($idempotencyKey === '' || strlen($idempotencyKey) > 255 || preg_match('/[\r\n\0]/', $idempotencyKey) === 1) {
            return $this->errorResponse(
                422,
                'MISSING_IDEMPOTENCY_KEY',
                'An idempotency key is required via Idempotency-Key header or idempotency_key body field.',
                $correlationId
            );
        }

        /** @var array<string, mixed> $input */
        $input = $request->all();
        $simulateProviderOutage = $this->shouldSimulateProviderOutage($request);

        $canonicalInput = $input;
        unset($canonicalInput['simulate_provider_outage'], $canonicalInput['simulate_provider_unavailable'], $canonicalInput['force_fallback']);
        $requestFingerprint = $this->computeFingerprint([
            'tenant_id' => (string) $tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $canonicalInput,
        ]);

        $sidecarDispatcher = function (array $context) use ($correlationId, $simulateProviderOutage): array {
            if ($simulateProviderOutage) {
                return [
                    'ok' => false,
                    'mode' => \Core\Client\ClientSelfServicePaymentPortalsAdapter::MODE_DEGRADED,
                    'degraded_fallback_used' => true,
                    'provider_unavailable' => true,
                    'error_envelope' => $this->adapter->buildErrorEnvelope($correlationId, true, true),
                    'attempts' => 0,
                    'http_status' => 503,
                    'correlation_id' => $correlationId,
                    'data' => null,
                ];
            }

            return $this->adapter->dispatch($context, $correlationId);
        };

        try {
            $executionResult = $this->service->executeVerification(
                (string) $tenantId,
                $idempotencyKey,
                $canonicalInput,
                $correlationId,
                $sidecarDispatcher
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $executionId = isset($executionResult['execution_id']) && is_string($executionResult['execution_id']) && $executionResult['execution_id'] !== ''
            ? $executionResult['execution_id']
            : 'exec_' . Str::uuid()->toString();

        $status = isset($executionResult['status']) && is_string($executionResult['status']) && $executionResult['status'] !== ''
            ? $executionResult['status']
            : 'INITIATED';

        $degradedFallbackUsed = (bool) ($executionResult['degraded_fallback_used'] ?? false);
        $providerUnavailable = (bool) ($executionResult['provider_unavailable'] ?? $degradedFallbackUsed);
        $errorEnvelope = is_array($executionResult['error_envelope'] ?? null)
            ? $executionResult['error_envelope']
            : (is_array($executionResult['provider_error'] ?? null) ? $executionResult['provider_error'] : null);
        $data = is_array($executionResult['data'] ?? null)
            ? $executionResult['data']
            : $executionResult;

        $storedPayload = [
            'data' => $data,
            'provider_unavailable' => $providerUnavailable,
            'error_envelope' => $errorEnvelope,
        ];

        $payloadJson = (string) json_encode($storedPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $auditChecksum = isset($executionResult['audit_checksum']) && is_string($executionResult['audit_checksum']) && $executionResult['audit_checksum'] !== ''
            ? $executionResult['audit_checksum']
            : $this->computeAuditChecksum(null, $executionId, (string) $tenantId, $status, 1, $payloadJson);

        try {
            $persisted = $this->repository->atomicIdempotentCreate([
                'execution_id' => $executionId,
                'tenant_id' => (string) $tenantId,
                'idempotency_key' => $idempotencyKey,
                'status' => $status,
                'schema_version' => self::SCHEMA_VERSION,
                'payload_json' => $payloadJson,
                'request_fingerprint' => $requestFingerprint,
                'previous_checksum' => null,
                'audit_checksum' => $auditChecksum,
                'version' => 1,
                'correlation_id' => $correlationId,
                'zed_token' => $zedToken,
                'degraded_fallback_used' => $degradedFallbackUsed,
            ]);
        } catch (HttpException $exception) {
            return $this->errorResponse(
                $exception->getStatusCode(),
                'IDEMPOTENCY_CONFLICT',
                $exception->getMessage(),
                $correlationId
            );
        }

        $state = $persisted['state'];
        $replayed = $persisted['replayed'];

        return response()->json(
            $this->buildStateEnvelope($state, $replayed),
            $replayed ? 200 : 201
        );
    }

    public function show(Request $request, string $executionId): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $tenantId = $this->resolveTenantId($request);
        $actorRole = $this->resolveActorRole($request);
        $zedToken = $this->resolveZedToken($request);

        try {
            $this->authorizer->authorize('read', $tenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $state = $this->repository->findByExecutionId($executionId);
        if ($state === null) {
            return $this->errorResponse(
                404,
                'EXECUTION_NOT_FOUND',
                sprintf('Payment portal execution "%s" was not found.', $executionId),
                $correlationId
            );
        }

        try {
            $this->authorizer->authorize('read', $tenantId, $actorRole, $state->tenant_id, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        return response()->json($this->buildStateEnvelope($state, false), 200);
    }

    public function transition(ClientPaymentPortalTransitionRequest $request, string $executionId): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $tenantId = $this->resolveTenantId($request);
        $actorRole = $this->resolveActorRole($request);
        $zedToken = $this->resolveZedToken($request);

        try {
            $this->authorizer->authorize('transition', $tenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $targetStatus = $request->input('target_status', $request->input('to_status', $request->input('status')));
        if (! is_string($targetStatus) || trim($targetStatus) === '') {
            return $this->errorResponse(
                422,
                'INVALID_TARGET_STATUS',
                'A non-empty target_status is required to transition execution state.',
                $correlationId
            );
        }
        $targetStatus = trim($targetStatus);

        $rawExpectedVersion = $request->input('expected_version');
        $providedExpectedVersion = null;
        if ($rawExpectedVersion !== null) {
            if (! is_int($rawExpectedVersion) && ! (is_string($rawExpectedVersion) && ctype_digit($rawExpectedVersion))) {
                return $this->errorResponse(
                    422,
                    'INVALID_EXPECTED_VERSION',
                    'expected_version must be a positive integer.',
                    $correlationId
                );
            }

            $providedExpectedVersion = (int) $rawExpectedVersion;
            if ($providedExpectedVersion < 1) {
                return $this->errorResponse(
                    422,
                    'INVALID_EXPECTED_VERSION',
                    'expected_version must be at least 1.',
                    $correlationId
                );
            }
        }

        $state = $this->repository->findByExecutionId($executionId);
        if ($state === null) {
            return $this->errorResponse(
                404,
                'EXECUTION_NOT_FOUND',
                sprintf('Payment portal execution "%s" was not found.', $executionId),
                $correlationId
            );
        }

        try {
            $this->authorizer->authorize('transition', $tenantId, $actorRole, $state->tenant_id, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $expectedVersion = $providedExpectedVersion ?? $state->version;
        if ($expectedVersion !== $state->version) {
            return $this->errorResponse(
                409,
                'VERSION_CONFLICT',
                sprintf(
                    'Optimistic concurrency conflict: expected version %d but current version is %d.',
                    $expectedVersion,
                    $state->version
                ),
                $correlationId
            );
        }

        $existingPayload = $state->getDecodedPayload();
        $simulateProviderOutage = $this->shouldSimulateProviderOutage($request);

        try {
            $currentData = is_array($existingPayload['data'] ?? null) ? $existingPayload['data'] : $existingPayload;
            $transitionResult = $this->service->computeTransition(
                $state->tenant_id,
                $state->idempotency_key,
                $state->status,
                $state->audit_checksum,
                $currentData,
                $request->all(),
                $correlationId
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $nextStatus = isset($transitionResult['status']) && is_string($transitionResult['status']) && $transitionResult['status'] !== ''
            ? $transitionResult['status']
            : $targetStatus;

        $nextDegraded = (bool) ($transitionResult['degraded_fallback_used'] ?? $state->degraded_fallback_used);
        $nextProviderUnavailable = (bool) ($transitionResult['provider_unavailable'] ?? ($existingPayload['provider_unavailable'] ?? $nextDegraded));
        $nextErrorEnvelope = is_array($transitionResult['error_envelope'] ?? null)
            ? $transitionResult['error_envelope']
            : (is_array($existingPayload['error_envelope'] ?? null) ? $existingPayload['error_envelope'] : null);
        $nextData = is_array($transitionResult['data'] ?? null)
            ? $transitionResult['data']
            : (is_array($existingPayload['data'] ?? null) ? $existingPayload['data'] : $existingPayload);

        $nextStoredPayload = [
            'data' => $nextData,
            'provider_unavailable' => $nextProviderUnavailable,
            'error_envelope' => $nextErrorEnvelope,
        ];
        $nextPayloadJson = (string) json_encode($nextStoredPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        $previousChecksum = $state->audit_checksum;
        $nextChecksum = isset($transitionResult['audit_checksum']) && is_string($transitionResult['audit_checksum']) && $transitionResult['audit_checksum'] !== ''
            ? $transitionResult['audit_checksum']
            : $this->computeAuditChecksum(
                $previousChecksum,
                $state->execution_id,
                $state->tenant_id,
                $nextStatus,
                $expectedVersion + 1,
                $nextPayloadJson
            );

        try {
            $updated = $this->repository->atomicTransition(
                $state->execution_id,
                $state->tenant_id,
                $expectedVersion,
                [
                    'status' => $nextStatus,
                    'payload_json' => $nextPayloadJson,
                    'previous_checksum' => $previousChecksum,
                    'audit_checksum' => $nextChecksum,
                    'correlation_id' => $correlationId,
                    'zed_token' => $zedToken ?? $state->zed_token,
                    'degraded_fallback_used' => $nextDegraded,
                ]
            );
        } catch (HttpException $exception) {
            return $this->errorResponse(
                $exception->getStatusCode(),
                'VERSION_CONFLICT',
                $exception->getMessage(),
                $correlationId
            );
        }

        return response()->json($this->buildStateEnvelope($updated, false), 200);
    }

    public function stream(Request $request, string $executionId): StreamedResponse|JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $tenantId = $this->resolveTenantId($request);
        $actorRole = $this->resolveActorRole($request);
        $zedToken = $this->resolveZedToken($request);

        try {
            $this->authorizer->authorize('stream', $tenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $state = $this->repository->findByExecutionId($executionId);
        if ($state === null) {
            return $this->errorResponse(
                404,
                'EXECUTION_NOT_FOUND',
                sprintf('Payment portal execution "%s" was not found.', $executionId),
                $correlationId
            );
        }

        try {
            $this->authorizer->authorize('stream', $tenantId, $actorRole, $state->tenant_id, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $decoded = $state->getDecodedPayload();
        $persistedData = is_array($decoded['data'] ?? null) ? $decoded['data'] : $decoded;
        $frames = $this->service->buildSseFrames(
            $state->execution_id,
            $state->tenant_id,
            $correlationId,
            $persistedData,
            $state->status,
            $state->audit_checksum,
            $state->degraded_fallback_used
        );

        return response()->stream(
            static function () use ($frames): void {
                foreach ($frames as $frame) {
                    if (is_string($frame['raw'] ?? null) && $frame['raw'] !== '') {
                        echo $frame['raw'];
                    } else {
                        $evId = is_string($frame['id'] ?? null) ? $frame['id'] : '';
                        $evName = is_string($frame['event'] ?? null) ? $frame['event'] : self::EVENT_TYPE;
                        $evData = json_encode($frame['data'] ?? $frame, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                        echo "id: {$evId}\nevent: {$evName}\ndata: " . ($evData !== false ? $evData : '{}') . "\n\n";
                    }
                    if (ob_get_level() > 0) {
                        @ob_flush();
                    }
                    flush();
                }
            },
            200,
            [
                'Content-Type' => 'text/event-stream',
                'Cache-Control' => 'no-cache, no-store, must-revalidate',
                'X-Accel-Buffering' => 'no',
            ]
        );
    }

    private function shouldSimulateProviderOutage(Request $request): bool
    {
        if (app()->isProduction()) {
            return false;
        }

        $configured = config('client_payment_portal.allow_fault_injection');
        $allowed = is_bool($configured) ? $configured : app()->environment(['local', 'testing']);
        if (!$allowed) {
            return false;
        }

        foreach (['X-Simulate-Provider-Outage', 'X-Simulate-Provider-Unavailable'] as $hdrName) {
            $header = $request->header($hdrName);
            if (is_string($header) && in_array(strtolower(trim($header)), ['1', 'true', 'yes', 'on'], true)) {
                return true;
            }
        }

        $bodyFlag = $request->input('simulate_provider_outage', false);
        if (is_bool($bodyFlag)) {
            return $bodyFlag;
        }

        if (is_int($bodyFlag) || is_string($bodyFlag)) {
            return in_array(strtolower(trim((string) $bodyFlag)), ['1', 'true', 'yes', 'on'], true);
        }

        return false;
    }

    /**
     * @return array<string, mixed>
     */
    private function buildStateEnvelope(ClientPaymentPortalState $state, bool $replayed): array
    {
        $decoded = $state->getDecodedPayload();
        $data = is_array($decoded['data'] ?? null) ? $decoded['data'] : $decoded;
        $providerUnavailable = (bool) ($decoded['provider_unavailable'] ?? $state->degraded_fallback_used);
        $errorEnvelope = is_array($decoded['error_envelope'] ?? null) ? $decoded['error_envelope'] : null;

        return [
            'schema_version' => $state->schema_version !== '' ? $state->schema_version : self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'execution_id' => $state->execution_id,
            'tenant_id' => $state->tenant_id,
            'idempotency_key' => $state->idempotency_key,
            'status' => $state->status,
            'version' => (int) $state->version,
            'previous_checksum' => $state->previous_checksum,
            'audit_checksum' => $state->audit_checksum,
            'correlation_id' => $state->correlation_id,
            'zed_token' => $state->zed_token,
            'degraded_fallback_used' => (bool) $state->degraded_fallback_used,
            'replayed' => $replayed,
            'error_envelope' => $errorEnvelope,
            'provider_unavailable' => $providerUnavailable,
            'data' => $data,
        ];
    }

    private function domainErrorResponse(DomainException $exception, string $correlationId): JsonResponse
    {
        $httpStatus = $exception->getHttpStatus();
        if ($httpStatus < 400 || $httpStatus > 599) {
            $httpStatus = 400;
        }

        $errorCode = $exception->getErrorCode();
        $message = $exception->getMessage();

        return response()->json([
            'schema_version' => self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'correlation_id' => $correlationId,
            'error' => $exception->toErrorEnvelope($correlationId),
            'error_envelope' => $exception->toErrorEnvelope($correlationId),
            'error_code' => $errorCode,
            'message' => $message,
        ], $httpStatus);
    }

    /**
     * @param array<string, mixed> $details
     */
    private function errorResponse(
        int $statusCode,
        string $errorCode,
        string $message,
        string $correlationId,
        array $details = []
    ): JsonResponse {
        $errorEnvelope = [
            'code' => $errorCode,
            'error_code' => $errorCode,
            'message' => $message,
            'http_status' => $statusCode,
            'retryable' => $statusCode >= 500 || $statusCode === 429,
            'correlation_id' => $correlationId,
            'details' => $details !== [] ? $details : null,
        ];

        return response()->json([
            'schema_version' => self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'correlation_id' => $correlationId,
            'error' => $errorEnvelope,
            'error_envelope' => $errorEnvelope,
            'error_code' => $errorCode,
            'message' => $message,
        ], $statusCode);
    }

    private function resolveCorrelationId(Request $request): string
    {
        $header = $request->header('X-Correlation-Id');
        if (is_string($header) && trim($header) !== '') {
            return trim($header);
        }

        $body = $request->input('correlation_id');
        if (is_string($body) && trim($body) !== '') {
            return trim($body);
        }

        return Str::uuid()->toString();
    }

    private function resolveTenantId(Request $request): ?string
    {
        $header = $request->header('X-Tenant-Id');
        if (is_string($header)) {
            return $header;
        }

        $body = $request->input('tenant_id');
        if (is_string($body)) {
            return $body;
        }

        return null;
    }

    /**
     * @return string|list<string>|null
     */
    private function resolveActorRole(Request $request): string|array|null
    {
        foreach (['X-Actor-Role', 'X-Actor-Roles', 'X-Role', 'X-Roles'] as $headerName) {
            $header = $request->header($headerName);
            if (is_string($header) && trim($header) !== '') {
                if (str_contains($header, ',')) {
                    return array_map(
                        static fn (string $part): string => trim($part),
                        explode(',', $header)
                    );
                }

                return trim($header);
            }
        }

        foreach (['actor_role', 'actor_roles', 'role', 'roles'] as $fieldName) {
            $value = $request->input($fieldName);
            if (is_string($value) && trim($value) !== '') {
                return trim($value);
            }
            if (is_array($value) && $value !== []) {
                $roles = [];
                foreach ($value as $item) {
                    if (is_string($item) && trim($item) !== '') {
                        $roles[] = trim($item);
                    }
                }
                if ($roles !== []) {
                    return $roles;
                }
            }
        }

        return null;
    }

    private function resolveZedToken(Request $request): ?string
    {
        if ($request->headers->has('X-Zed-Token')) {
            $header = $request->header('X-Zed-Token');

            return is_string($header) ? $header : '';
        }

        if ($request->exists('zed_token')) {
            $body = $request->input('zed_token');

            return is_string($body) ? $body : '';
        }

        return null;
    }

    private function resolveIdempotencyKey(Request $request): string
    {
        foreach (['Idempotency-Key', 'X-Idempotency-Key'] as $headerName) {
            $header = $request->header($headerName);
            if (is_string($header) && trim($header) !== '') {
                return trim($header);
            }
        }

        $body = $request->input('idempotency_key');
        if (is_string($body) && trim($body) !== '') {
            return trim($body);
        }

        return '';
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function computeFingerprint(array $payload): string
    {
        $normalized = $this->sortKeysRecursively($payload);

        return hash('sha256', (string) json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /**
     * @param array<int|string, mixed> $value
     * @return array<int|string, mixed>
     */
    private function sortKeysRecursively(array $value): array
    {
        if (! array_is_list($value)) {
            ksort($value);
        }

        foreach ($value as $key => $item) {
            if (is_array($item)) {
                $value[$key] = $this->sortKeysRecursively($item);
            }
        }

        return $value;
    }

    private function computeAuditChecksum(
        ?string $previousChecksum,
        string $executionId,
        string $tenantId,
        string $status,
        int $version,
        string $payloadJson
    ): string {
        return hash('sha256', implode('|', [
            $previousChecksum ?? 'GENESIS',
            $executionId,
            $tenantId,
            $status,
            (string) $version,
            $payloadJson,
        ]));
    }
}
