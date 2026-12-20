<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\TsBillingMeteringExecuteRequest;
use App\Http\Requests\TsBillingMeteringTransitionRequest;
use App\Models\TsBillingMeteringState;
use App\Repositories\TsBillingMeteringStateRepository;
use Core\Ts\DomainException;
use Core\Ts\TsBillingMeteringSidecarApiAdapter;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Core\Ts\TsBillingMeteringSidecarApiService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * HTTP controller for Feature R20-F01 (TS Billing & Metering Sidecar API).
 */
class TsBillingMeteringSidecarController extends Controller
{
    private TsBillingMeteringSidecarApiService $service;
    private TsBillingMeteringSidecarApiAdapter $adapter;
    private TsBillingMeteringStateRepository $repository;
    private TsBillingMeteringSidecarApiSchema $schema;

    public function __construct(
        TsBillingMeteringSidecarApiService $service,
        TsBillingMeteringSidecarApiAdapter $adapter,
        TsBillingMeteringStateRepository $repository,
        ?TsBillingMeteringSidecarApiSchema $schema = null
    ) {
        $this->service = $service;
        $this->adapter = $adapter;
        $this->repository = $repository;
        $this->schema = $schema ?? new TsBillingMeteringSidecarApiSchema();
    }

    public function execute(TsBillingMeteringExecuteRequest $request): JsonResponse
    {
        $correlationId = 'corr_' . bin2hex(random_bytes(16));
        $zedToken = null;

        try {
            $headers = $this->extractHeaders($request);
            $correlationId = $headers['correlation_id'];
            $zedToken = $headers['zed_token'];
            $this->service->getAuthorizer()->authorize(
                'execute',
                $headers['tenant_id'],
                $headers['actor_role'],
                $headers['tenant_id'],
                $zedToken
            );

            $tenantId = (string) $headers['tenant_id'];
            $idempotencyKey = $headers['idempotency_key'];
            if ($idempotencyKey === null || $idempotencyKey === '') {
                throw new DomainException(
                    'The Idempotency-Key header is required.',
                    'MISSING_IDEMPOTENCY_KEY',
                    422,
                    ['header' => 'Idempotency-Key'],
                    false
                );
            }

            /** @var array<string, mixed> $rawPayload */
            $rawPayload = $request->all();
            $validation = $this->schema->validateExecutePayload($rawPayload);
            if (!$validation['valid']) {
                throw new DomainException(
                    'Execute payload validation failed.',
                    'SCHEMA_VALIDATION_FAILED',
                    422,
                    ['errors' => $validation['errors']],
                    false
                );
            }
            $validatedPayload = $validation['normalized'];
            $fingerprint = $this->schema->requestFingerprint($validatedPayload);

            $existing = $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
            if ($existing !== null) {
                if (hash_equals($existing->request_fingerprint, $fingerprint)) {
                    return $this->jsonResponse(
                        $this->formatStateResponse($existing, true),
                        200,
                        $correlationId,
                        $zedToken,
                        ['X-Idempotency-Replayed' => 'true']
                    );
                }

                throw new DomainException(
                    'Idempotency-Key was already used with a different request payload.',
                    'IDEMPOTENCY_CONFLICT',
                    409,
                    ['idempotency_key' => $idempotencyKey],
                    false
                );
            }

            $pipelineResult = $this->service->executePipeline(
                $tenantId,
                $idempotencyKey,
                $rawPayload,
                $correlationId,
                fn (array $ctx): array => $this->adapter->dispatch($ctx, $correlationId)
            );

            $executionId = (string) ($pipelineResult['execution_id'] ?? ('exec_' . bin2hex(random_bytes(12))));
            $status = (string) ($pipelineResult['status'] ?? 'completed');
            $schemaVersion = (string) ($pipelineResult['schema_version'] ?? TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION);
            $degradedFallback = (bool) ($pipelineResult['degraded_fallback_used'] ?? false);

            $payloadToPersist = $this->buildPersistedPayload($pipelineResult, $validatedPayload);
            $payloadJson = $this->schema->canonicalJson($payloadToPersist);
            $auditChecksum = (string) ($pipelineResult['audit_checksum'] ?? hash('sha256', $payloadJson));
            $previousChecksum = isset($pipelineResult['previous_checksum']) && $pipelineResult['previous_checksum'] !== ''
                ? (string) $pipelineResult['previous_checksum']
                : null;

            $persisted = $this->repository->atomicIdempotentCreate([
                'execution_id' => $executionId,
                'tenant_id' => $tenantId,
                'idempotency_key' => $idempotencyKey,
                'status' => $status,
                'schema_version' => $schemaVersion,
                'payload_json' => $payloadJson,
                'request_fingerprint' => (string) ($pipelineResult['request_fingerprint'] ?? $fingerprint),
                'audit_checksum' => $auditChecksum,
                'previous_checksum' => $previousChecksum,
                'version' => 1,
                'correlation_id' => $correlationId,
                'zed_token' => $zedToken,
                'degraded_fallback_used' => $degradedFallback,
            ]);

            if ($persisted['conflict']) {
                throw new DomainException(
                    'Idempotency-Key conflict detected on concurrent execution.',
                    'IDEMPOTENCY_CONFLICT',
                    409,
                    ['idempotency_key' => $idempotencyKey],
                    false
                );
            }

            $state = $persisted['state'];
            $replayed = $persisted['replayed'];
            $httpStatus = $replayed ? 200 : 201;
            $extraHeaders = $replayed ? ['X-Idempotency-Replayed' => 'true'] : [];

            return $this->jsonResponse(
                $this->formatStateResponse($state, $replayed, $pipelineResult),
                $httpStatus,
                $correlationId,
                $zedToken,
                $extraHeaders
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId, $zedToken);
        }
    }

    public function show(Request $request, string $executionId): JsonResponse
    {
        $correlationId = 'corr_' . bin2hex(random_bytes(16));
        $zedToken = null;

        try {
            $headers = $this->extractHeaders($request);
            $correlationId = $headers['correlation_id'];
            $zedToken = $headers['zed_token'];
            $this->service->getAuthorizer()->authorize(
                'read',
                $headers['tenant_id'],
                $headers['actor_role'],
                null,
                $zedToken
            );

            $record = $this->repository->findByExecutionId($executionId);
            if ($record === null) {
                throw new DomainException(
                    'Requested execution record was not found.',
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId],
                    false
                );
            }

            $this->service->getAuthorizer()->authorize(
                'read',
                $headers['tenant_id'],
                $headers['actor_role'],
                $record->tenant_id,
                $zedToken
            );

            return $this->jsonResponse(
                $this->formatStateResponse($record, false),
                200,
                $correlationId,
                $zedToken
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId, $zedToken);
        }
    }

    public function transition(TsBillingMeteringTransitionRequest $request, string $executionId): JsonResponse
    {
        $correlationId = 'corr_' . bin2hex(random_bytes(16));
        $zedToken = null;

        try {
            $headers = $this->extractHeaders($request);
            $correlationId = $headers['correlation_id'];
            $zedToken = $headers['zed_token'];
            $this->service->getAuthorizer()->authorize(
                'transition',
                $headers['tenant_id'],
                $headers['actor_role'],
                null,
                $zedToken
            );

            $record = $this->repository->findByExecutionId($executionId);
            if ($record === null) {
                throw new DomainException(
                    'Requested execution record was not found.',
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId],
                    false
                );
            }

            $this->service->getAuthorizer()->authorize(
                'transition',
                $headers['tenant_id'],
                $headers['actor_role'],
                $record->tenant_id,
                $zedToken
            );

            /** @var array<string, mixed> $transitionInput */
            $transitionInput = $request->all();
            if (array_key_exists('expected_version', $transitionInput) && (int) $transitionInput['expected_version'] !== (int) $record->version) {
                throw new DomainException(
                    'Optimistic lock conflict: execution version does not match expected_version.',
                    'OPTIMISTIC_LOCK_CONFLICT',
                    409,
                    ['expected_version' => (int) $transitionInput['expected_version'], 'current_version' => (int) $record->version],
                    true
                );
            }
            $currentPayload = $record->getDecodedPayload();

            $computed = $this->service->computeTransition(
                $record->tenant_id,
                $record->idempotency_key,
                $record->status,
                $record->audit_checksum,
                $currentPayload,
                $transitionInput,
                $correlationId
            );

            $nextStatus = $computed['status'];
            $nextPayload = $computed['payload'];
            $nextChecksum = $computed['audit_checksum'];
            $degradedFallback = $nextStatus === 'DEGRADED_FALLBACK' || (bool) $record->degraded_fallback_used;

            $updated = $this->repository->atomicTransition(
                $record,
                $nextStatus,
                $nextPayload,
                $nextChecksum,
                $correlationId,
                $degradedFallback
            );

            return $this->jsonResponse(
                $this->formatStateResponse($updated, false, $computed),
                200,
                $correlationId,
                $zedToken
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId, $zedToken);
        }
    }

    public function stream(Request $request, string $executionId): StreamedResponse|JsonResponse
    {
        $correlationId = 'corr_' . bin2hex(random_bytes(16));
        $zedToken = null;

        try {
            $headers = $this->extractHeaders($request);
            $correlationId = $headers['correlation_id'];
            $zedToken = $headers['zed_token'];
            $this->service->getAuthorizer()->authorize(
                'stream',
                $headers['tenant_id'],
                $headers['actor_role'],
                null,
                $zedToken
            );

            $record = $this->repository->findByExecutionId($executionId);
            if ($record === null) {
                throw new DomainException(
                    'Requested execution record was not found.',
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId],
                    false
                );
            }

            $this->service->getAuthorizer()->authorize(
                'stream',
                $headers['tenant_id'],
                $headers['actor_role'],
                $record->tenant_id,
                $zedToken
            );

            $frames = $this->service->buildSseFrames(
                $record->execution_id,
                $record->tenant_id,
                $correlationId,
                $record->getDecodedPayload(),
                $record->status,
                $record->audit_checksum,
                $record->degraded_fallback_used
            );

            $response = new StreamedResponse(function () use ($frames): void {
                foreach ($frames as $frame) {
                    $frameId = $frame['id'];
                    $eventType = $frame['event'];
                    $encodedData = json_encode($frame['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

                    echo "id: {$frameId}\n";
                    echo "event: {$eventType}\n";
                    echo "data: {$encodedData}\n\n";

                    if (function_exists('ob_flush') && ob_get_level() > 0) {
                        @ob_flush();
                    }
                    flush();
                }
            }, 200, [
                'Content-Type' => 'text/event-stream; charset=utf-8',
                'Cache-Control' => 'no-cache, no-store',
                'X-Accel-Buffering' => 'no',
            ]);

            $this->applyStandardHeaders($response, $correlationId, $zedToken);

            return $response;
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId, $zedToken);
        }
    }

    public function healthz(Request $request): JsonResponse
    {
        $headers = $this->extractHeaders($request);
        $correlationId = $headers['correlation_id'];
        $zedToken = $headers['zed_token'];

        $telemetryBuffer = $this->extractTelemetryMetrics($this->service->getTelemetryBuffer());
        $featureFlags = $this->extractFeatureFlags($this->service->getFeatureFlags());

        return $this->jsonResponse([
            'status' => 'ok',
            'feature_id' => TsBillingMeteringSidecarApiSchema::FEATURE_ID,
            'owner' => TsBillingMeteringSidecarApiSchema::OWNER,
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'circuit_breaker' => $this->adapter->getCircuitBreaker()->getMetrics(),
            'telemetry_buffer' => $telemetryBuffer,
            'feature_flags' => $featureFlags,
        ], 200, $correlationId, $zedToken);
    }

    /**
     * @return array{
     *     tenant_id: string|null,
     *     actor_role: string|null,
     *     idempotency_key: string|null,
     *     correlation_id: string,
     *     zed_token: string|null
     * }
     */
    private function extractHeaders(Request $request): array
    {
        $tenantId = $this->normalizeHeader($request->header('X-Tenant-Id'));
        $actorRole = $this->normalizeHeader($request->header('X-Actor-Role'));
        $idempotencyKey = $this->normalizeHeader($request->header('Idempotency-Key'));
        $correlationId = $this->normalizeHeader($request->header('X-Correlation-Id'));
        $zedToken = $this->normalizeHeader($request->header('ZedToken'));

        if ($correlationId === null) {
            $correlationId = 'corr_' . bin2hex(random_bytes(16));
        }

        $limits = [
            'X-Tenant-Id' => [$tenantId, 128],
            'X-Actor-Role' => [$actorRole, 64],
            'Idempotency-Key' => [$idempotencyKey, 191],
            'X-Correlation-Id' => [$correlationId, 64],
            'ZedToken' => [$zedToken, 255],
        ];
        foreach ($limits as $headerName => [$headerValue, $maxLen]) {
            if ($headerValue !== null && strlen($headerValue) > $maxLen) {
                throw new DomainException(
                    sprintf('Header %s exceeds maximum length of %d characters.', $headerName, $maxLen),
                    'INVALID_HEADER',
                    422,
                    ['header' => $headerName, 'max_length' => $maxLen]
                );
            }
        }

        return [
            'tenant_id' => $tenantId,
            'actor_role' => $actorRole,
            'idempotency_key' => $idempotencyKey,
            'correlation_id' => $correlationId,
            'zed_token' => $zedToken,
        ];
    }

    /**
     * @param string|array<int, string>|null $value
     */
    private function normalizeHeader(string|array|null $value): ?string
    {
        if (is_array($value)) {
            $value = $value[0] ?? null;
        }
        if ($value === null) {
            return null;
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            throw new DomainException(
                'Header contains invalid control characters.',
                'INVALID_HEADER',
                422
            );
        }

        $trimmed = trim($value);

        return $trimmed === '' ? null : $trimmed;
    }

    /**
     * @param array<string, mixed> $pipelineResult
     * @param array<string, mixed> $validatedPayload
     * @return array<string, mixed>
     */
    private function buildPersistedPayload(array $pipelineResult, array $validatedPayload): array
    {
        $payload = is_array($pipelineResult['payload'] ?? null)
            ? $pipelineResult['payload']
            : $validatedPayload;

        if (isset($pipelineResult['metering_summary']) && !isset($payload['metering_summary'])) {
            $payload['metering_summary'] = $pipelineResult['metering_summary'];
        }
        if (isset($pipelineResult['dag']) && !isset($payload['dag'])) {
            $payload['dag'] = $pipelineResult['dag'];
        }
        if (isset($pipelineResult['error_envelope']) && !isset($payload['error_envelope'])) {
            $payload['error_envelope'] = $pipelineResult['error_envelope'];
        }

        return $payload;
    }

    /**
     * @param array<string, mixed>|null $runtimeResult
     * @return array<string, mixed>
     */
    private function formatStateResponse(
        TsBillingMeteringState $state,
        bool $replayed,
        ?array $runtimeResult = null
    ): array {
        $decoded = $state->getDecodedPayload();
        $meteringSummary = $runtimeResult['metering_summary']
            ?? $decoded['metering_summary']
            ?? null;
        $dag = $runtimeResult['dag']
            ?? $decoded['dag']
            ?? null;
        $errorEnvelope = $runtimeResult['error_envelope']
            ?? $decoded['error_envelope']
            ?? null;

        $response = [
            'schema_version' => $state->schema_version,
            'execution_id' => $state->execution_id,
            'tenant_id' => $state->tenant_id,
            'idempotency_key' => $state->idempotency_key,
            'status' => $state->status,
            'audit_checksum' => $state->audit_checksum,
            'previous_checksum' => $state->previous_checksum,
            'version' => (int) $state->version,
            'replayed' => $replayed,
            'degraded_fallback_used' => (bool) $state->degraded_fallback_used,
            'correlation_id' => $state->correlation_id,
            'zed_token' => $state->zed_token,
            'metering_summary' => $meteringSummary,
            'dag' => $dag,
        ];

        $response['error_envelope'] = $errorEnvelope;

        return $response;
    }

    private function domainErrorResponse(
        DomainException $exception,
        string $correlationId,
        ?string $zedToken
    ): JsonResponse {
        $status = $exception->getHttpStatus();
        if ($status < 400 || $status > 599) {
            $status = 400;
        }

        return $this->jsonResponse([
            'error' => [
                'code' => $exception->getErrorCode(),
                'message' => $exception->getMessage(),
                'details' => $exception->getDetails(),
                'retryable' => $exception->isRetryable(),
            ],
            'correlation_id' => $correlationId,
        ], $status, $correlationId, $zedToken);
    }

    /**
     * @param array<string, mixed> $data
     * @param array<string, string> $extraHeaders
     */
    private function jsonResponse(
        array $data,
        int $status,
        string $correlationId,
        ?string $zedToken,
        array $extraHeaders = []
    ): JsonResponse {
        $response = new JsonResponse($data, $status);
        $this->applyStandardHeaders($response, $correlationId, $zedToken, $extraHeaders);

        return $response;
    }

    /**
     * @param array<string, string> $extraHeaders
     */
    private function applyStandardHeaders(
        Response $response,
        string $correlationId,
        ?string $zedToken,
        array $extraHeaders = []
    ): void {
        $response->headers->set('X-Correlation-Id', $correlationId);
        $response->headers->set('X-Schema-Version', TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION);
        $response->headers->set('X-Feature-Owner', TsBillingMeteringSidecarApiSchema::OWNER);

        if ($zedToken !== null && $zedToken !== '') {
            $response->headers->set('ZedToken', $zedToken);
        }

        foreach ($extraHeaders as $name => $value) {
            $response->headers->set($name, $value);
        }
    }

    /**
     * @return array{count: int, capacity: int, dropped: int}
     */
    private function extractTelemetryMetrics(object $buffer): array
    {
        if (method_exists($buffer, 'getMetrics')) {
            /** @var array<string, mixed> $metrics */
            $metrics = $buffer->getMetrics();

            return [
                'count' => (int) ($metrics['count'] ?? $metrics['size'] ?? 0),
                'capacity' => (int) ($metrics['capacity'] ?? 0),
                'dropped' => (int) ($metrics['dropped'] ?? $metrics['dropped_count'] ?? 0),
            ];
        }

        if (method_exists($buffer, 'getStats')) {
            /** @var array<string, mixed> $stats */
            $stats = $buffer->getStats();

            return [
                'count' => (int) ($stats['count'] ?? $stats['size'] ?? 0),
                'capacity' => (int) ($stats['capacity'] ?? 0),
                'dropped' => (int) ($stats['dropped'] ?? $stats['dropped_count'] ?? 0),
            ];
        }

        $count = method_exists($buffer, 'count') ? (int) $buffer->count() : 0;
        $capacity = method_exists($buffer, 'capacity')
            ? (int) $buffer->capacity()
            : (method_exists($buffer, 'getCapacity') ? (int) $buffer->getCapacity() : 0);
        $dropped = method_exists($buffer, 'droppedCount')
            ? (int) $buffer->droppedCount()
            : (method_exists($buffer, 'getDroppedCount') ? (int) $buffer->getDroppedCount() : 0);

        return [
            'count' => $count,
            'capacity' => $capacity,
            'dropped' => $dropped,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function extractFeatureFlags(object $flags): array
    {
        if (method_exists($flags, 'all')) {
            $result = $flags->all();

            return is_array($result) ? $result : [];
        }

        if (method_exists($flags, 'toArray')) {
            $result = $flags->toArray();

            return is_array($result) ? $result : [];
        }

        if (method_exists($flags, 'getAll')) {
            $result = $flags->getAll();

            return is_array($result) ? $result : [];
        }

        return [];
    }
}
