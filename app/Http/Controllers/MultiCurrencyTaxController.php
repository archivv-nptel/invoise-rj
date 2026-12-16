<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\MultiCurrencyTaxExecuteRequest;
use App\Http\Requests\MultiCurrencyTaxTransitionRequest;
use App\Models\MultiCurrencyTaxState;
use App\Repositories\MultiCurrencyTaxStateRepository;
use Core\MultiCurrency\DomainException;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstAdapter;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstService;
use Core\MultiCurrency\TenantAuthorizer;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * HTTP API controller for Feature R20-F02 (Multi-Currency & Automated Tax/GST).
 */
class MultiCurrencyTaxController extends Controller
{
    private const MAX_TENANT_ID_LENGTH = 128;
    private const MAX_ACTOR_ROLE_LENGTH = 64;
    private const MAX_IDEMPOTENCY_KEY_LENGTH = 191;
    private const MAX_CORRELATION_ID_LENGTH = 64;
    private const MAX_ZED_TOKEN_LENGTH = 255;
    private const MAX_EXECUTION_ID_LENGTH = 64;

    public function __construct(
        private readonly MultiCurrencyAutomatedTaxGstService $service,
        private readonly MultiCurrencyAutomatedTaxGstAdapter $adapter,
        private readonly MultiCurrencyAutomatedTaxGstSchema $schema,
        private readonly TenantAuthorizer $authorizer,
        private readonly MultiCurrencyTaxStateRepository $repository
    ) {
    }

    /**
     * Execute the multi-currency & automated tax/GST pipeline idempotently.
     */
    public function execute(MultiCurrencyTaxExecuteRequest $request): JsonResponse
    {
        $activeCorrelationId = $this->generateCorrelationId();

        try {
            $headers = $this->extractHeaders($request, true);
            $activeCorrelationId = $headers['correlation_id'];
            $tenantId = (string) $headers['tenant_id'];
            $idempotencyKey = (string) $headers['idempotency_key'];

            $this->authorizer->authorize(
                'execute',
                $headers['tenant_id'],
                $headers['actor_role'],
                $headers['tenant_id'],
                $headers['zed_token']
            );

            $rawPayload = $request->all();
            $validation = $this->schema->validateExecutePayload($rawPayload);
            if (!$validation['valid']) {
                throw new DomainException(
                    'Schema validation failed for internal.core.v1 execute payload.',
                    'SCHEMA_VALIDATION_FAILED',
                    422,
                    ['errors' => $validation['errors']]
                );
            }
            $normalized = $validation['normalized'];
            $fingerprint = $this->schema->requestFingerprint($normalized);

            $existing = $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
            if ($existing !== null) {
                if (!hash_equals((string) $existing->request_fingerprint, $fingerprint)) {
                    throw new DomainException(
                        'Idempotency key was previously used with a different request payload.',
                        'IDEMPOTENCY_CONFLICT',
                        409,
                        ['idempotency_key' => $idempotencyKey]
                    );
                }

                return $this->jsonResponse(
                    $this->formatStateResponse($existing, $activeCorrelationId, true),
                    200,
                    $activeCorrelationId,
                    ['X-Idempotent-Replay' => 'true']
                );
            }

            $allowFaultInjection = (bool) config('multi_currency_tax.allow_fault_injection', app()->environment(['local', 'testing']));
            $simulateOutage = $allowFaultInjection && (bool) ($rawPayload['simulate_provider_outage'] ?? false);
            $sidecarDispatcher = $simulateOutage
                ? static fn (array $context): array => [
                    'ok' => false,
                    'degraded_fallback_used' => true,
                    'error' => 'Simulated sidecar provider outage.',
                ]
                : fn (array $context): array => $this->adapter->dispatch($context, $activeCorrelationId);

            $pipelineResult = $this->service->executePipeline(
                $tenantId,
                $idempotencyKey,
                $rawPayload,
                $activeCorrelationId,
                $sidecarDispatcher
            );

            $executionId = 'exec_' . bin2hex(random_bytes(16));

            $status = $pipelineResult['status'] !== ''
                ? $pipelineResult['status']
                : 'COMPLETED';

            $canonicalPayloadJson = $this->schema->canonicalJson($pipelineResult);
            $auditChecksum = strlen($pipelineResult['audit_checksum']) === 64
                ? $pipelineResult['audit_checksum']
                : hash('sha256', $canonicalPayloadJson);

            $previousChecksum = strlen($pipelineResult['previous_checksum']) === 64
                ? $pipelineResult['previous_checksum']
                : null;

            $degradedFallbackUsed = $pipelineResult['degraded_fallback_used']
                || $status === 'DEGRADED_FALLBACK';

            $outcome = $this->repository->atomicIdempotentCreate([
                'execution_id' => $executionId,
                'tenant_id' => $tenantId,
                'idempotency_key' => $idempotencyKey,
                'status' => $status,
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'payload_json' => $canonicalPayloadJson,
                'request_fingerprint' => strlen($pipelineResult['request_fingerprint']) === 64
                    ? $pipelineResult['request_fingerprint']
                    : $fingerprint,
                'previous_checksum' => $previousChecksum,
                'audit_checksum' => $auditChecksum,
                'version' => 1,
                'correlation_id' => $activeCorrelationId,
                'zed_token' => $headers['zed_token'],
                'degraded_fallback_used' => $degradedFallbackUsed,
            ]);

            if ($outcome['conflict']) {
                throw new DomainException(
                    'Idempotency key was previously used with a different request payload.',
                    'IDEMPOTENCY_CONFLICT',
                    409,
                    ['idempotency_key' => $idempotencyKey]
                );
            }

            $httpStatus = $outcome['replayed'] ? 200 : 201;

            return $this->jsonResponse(
                $this->formatStateResponse($outcome['state'], $activeCorrelationId, $outcome['replayed']),
                $httpStatus,
                $activeCorrelationId,
                ['X-Idempotent-Replay' => $outcome['replayed'] ? 'true' : 'false']
            );
        } catch (DomainException $e) {
            return $this->domainErrorResponse($e, $activeCorrelationId);
        }
    }

    /**
     * Retrieve a persisted execution state by execution ID.
     */
    public function show(Request $request, string $executionId): JsonResponse
    {
        $activeCorrelationId = $this->generateCorrelationId();

        try {
            $headers = $this->extractHeaders($request, false);
            $activeCorrelationId = $headers['correlation_id'];
            $this->validateExecutionId($executionId);

            $this->authorizer->authorize(
                'read',
                $headers['tenant_id'],
                $headers['actor_role'],
                $headers['tenant_id'],
                $headers['zed_token']
            );

            $record = $this->repository->findByExecutionId($executionId);
            if ($record === null) {
                throw new DomainException(
                    sprintf('Execution "%s" was not found.', $executionId),
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId]
                );
            }

            $this->authorizer->authorize(
                'read',
                $headers['tenant_id'],
                $headers['actor_role'],
                $record->tenant_id,
                $headers['zed_token']
            );

            return $this->jsonResponse(
                $this->formatStateResponse($record, $activeCorrelationId),
                200,
                $activeCorrelationId
            );
        } catch (DomainException $e) {
            return $this->domainErrorResponse($e, $activeCorrelationId);
        }
    }

    /**
     * Transition an execution state with optimistic concurrency control.
     */
    public function transition(MultiCurrencyTaxTransitionRequest $request, string $executionId): JsonResponse
    {
        $activeCorrelationId = $this->generateCorrelationId();

        try {
            $headers = $this->extractHeaders($request, false);
            $activeCorrelationId = $headers['correlation_id'];
            $this->validateExecutionId($executionId);

            $this->authorizer->authorize(
                'transition',
                $headers['tenant_id'],
                $headers['actor_role'],
                $headers['tenant_id'],
                $headers['zed_token']
            );

            $record = $this->repository->findByExecutionId($executionId);
            if ($record === null) {
                throw new DomainException(
                    sprintf('Execution "%s" was not found.', $executionId),
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId]
                );
            }

            $this->authorizer->authorize(
                'transition',
                $headers['tenant_id'],
                $headers['actor_role'],
                $record->tenant_id,
                $headers['zed_token']
            );

            $rawPayload = $request->all();
            $validation = $this->schema->validateTransitionPayload($rawPayload);
            if (!$validation['valid']) {
                throw new DomainException(
                    'Transition payload validation failed.',
                    'VALIDATION_ERROR',
                    422,
                    ['errors' => $validation['errors']]
                );
            }
            $rawExpectedVersion = $rawPayload['expected_version'] ?? null;
            if ($rawExpectedVersion !== null) {
                if (!is_int($rawExpectedVersion) && !(is_string($rawExpectedVersion) && ctype_digit($rawExpectedVersion))) {
                    throw new DomainException(
                        'expected_version must be a positive integer.',
                        'INVALID_EXPECTED_VERSION',
                        422
                    );
                }

                $expectedVersion = (int) $rawExpectedVersion;
                if ($expectedVersion < 1) {
                    throw new DomainException(
                        'expected_version must be a positive integer.',
                        'INVALID_EXPECTED_VERSION',
                        422
                    );
                }

                if ($expectedVersion !== (int) $record->version) {
                    throw new DomainException(
                        'Optimistic lock conflict: expected_version does not match current execution version.',
                        'OPTIMISTIC_LOCK_CONFLICT',
                        409,
                        [
                            'execution_id' => $executionId,
                            'expected_version' => $expectedVersion,
                            'actual_version' => (int) $record->version,
                        ],
                        true
                    );
                }
            } else {
                $expectedVersion = (int) $record->version;
            }

            $decodedCurrent = $record->getDecodedPayload();
            $currentPayloadNode = is_array($decodedCurrent['payload'] ?? null) ? $decodedCurrent['payload'] : $decodedCurrent;

            $transitionResult = $this->service->computeTransition(
                $record->tenant_id,
                $record->idempotency_key,
                $record->status,
                $record->audit_checksum,
                $currentPayloadNode,
                $rawPayload,
                $activeCorrelationId
            );

            $nextStatus = $transitionResult['status'];
            $mergedPayload = array_merge($decodedCurrent, [
                'status' => $nextStatus,
                'previous_checksum' => $transitionResult['previous_checksum'],
                'audit_checksum' => $transitionResult['audit_checksum'],
                'degraded_fallback_used' => $transitionResult['degraded_fallback_used'],
                'error_envelope' => $transitionResult['error_envelope'] ?? ($decodedCurrent['error_envelope'] ?? null),
                'payload' => $transitionResult['payload'],
                'correlation_id' => $activeCorrelationId,
            ]);

            $degradedFallbackUsed = $nextStatus === 'DEGRADED_FALLBACK'
                || (bool) $record->degraded_fallback_used
                || $transitionResult['degraded_fallback_used'];

            $mergedPayload['degraded_fallback_used'] = $degradedFallbackUsed;
            $canonicalPayloadJson = $this->schema->canonicalJson($mergedPayload);

            $auditChecksum = strlen($transitionResult['audit_checksum']) === 64
                ? $transitionResult['audit_checksum']
                : hash('sha256', $record->audit_checksum . '|' . $nextStatus . '|' . $canonicalPayloadJson);

            $updated = $this->repository->atomicTransition(
                $record->tenant_id,
                $record->execution_id,
                $expectedVersion,
                [
                    'status' => $nextStatus,
                    'payload_json' => $canonicalPayloadJson,
                    'previous_checksum' => $record->audit_checksum,
                    'audit_checksum' => $auditChecksum,
                    'correlation_id' => $activeCorrelationId,
                    'zed_token' => $headers['zed_token'] ?? $record->zed_token,
                    'degraded_fallback_used' => $degradedFallbackUsed,
                ]
            );

            return $this->jsonResponse(
                $this->formatStateResponse($updated, $activeCorrelationId),
                200,
                $activeCorrelationId
            );
        } catch (DomainException $e) {
            return $this->domainErrorResponse($e, $activeCorrelationId);
        }
    }

    /**
     * Stream execution state and telemetry frames over Server-Sent Events (SSE).
     */
    public function stream(Request $request, string $executionId): StreamedResponse|JsonResponse
    {
        $activeCorrelationId = $this->generateCorrelationId();

        try {
            $headers = $this->extractHeaders($request, false);
            $activeCorrelationId = $headers['correlation_id'];
            $this->validateExecutionId($executionId);

            $this->authorizer->authorize(
                'stream',
                $headers['tenant_id'],
                $headers['actor_role'],
                $headers['tenant_id'],
                $headers['zed_token']
            );

            $record = $this->repository->findByExecutionId($executionId);
            if ($record === null) {
                throw new DomainException(
                    sprintf('Execution "%s" was not found.', $executionId),
                    'EXECUTION_NOT_FOUND',
                    404,
                    ['execution_id' => $executionId]
                );
            }

            $this->authorizer->authorize(
                'stream',
                $headers['tenant_id'],
                $headers['actor_role'],
                $record->tenant_id,
                $headers['zed_token']
            );

            $decodedRecord = $record->getDecodedPayload();
            $payloadNode = is_array($decodedRecord['payload'] ?? null) ? $decodedRecord['payload'] : $decodedRecord;
            $frames = $this->service->buildSseFrames(
                $record->execution_id,
                $record->tenant_id,
                $activeCorrelationId,
                $payloadNode,
                $record->status,
                $record->audit_checksum,
                (bool) $record->degraded_fallback_used
            );
            $eventType = MultiCurrencyAutomatedTaxGstSchema::EVENT_TYPE;

            return new StreamedResponse(
                static function () use ($frames, $eventType, $record, $activeCorrelationId): void {
                    $index = 0;
                    foreach ($frames as $frame) {
                        $index++;
                        $frameId = $frame['id'] !== ''
                            ? $frame['id']
                            : sprintf('%s-%d', $record->execution_id, $index);

                        $frameEvent = $frame['event'] !== ''
                            ? $frame['event']
                            : $eventType;

                        $encoded = json_encode($frame['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                        $frameData = is_string($encoded) ? $encoded : '{}';

                        echo "id: {$frameId}\n";
                        echo "event: {$frameEvent}\n";
                        echo "data: {$frameData}\n\n";
                    }

                    if ($index === 0) {
                        $fallbackData = json_encode([
                            'execution_id' => $record->execution_id,
                            'tenant_id' => $record->tenant_id,
                            'status' => $record->status,
                            'version' => (int) $record->version,
                            'audit_checksum' => $record->audit_checksum,
                            'correlation_id' => $activeCorrelationId,
                        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

                        echo "id: {$record->execution_id}-1\n";
                        echo "event: {$eventType}\n";
                        echo 'data: ' . (is_string($fallbackData) ? $fallbackData : '{}') . "\n\n";
                    }
                },
                200,
                array_merge($this->standardHeaders($activeCorrelationId), [
                    'Content-Type' => 'text/event-stream; charset=utf-8',
                    'Cache-Control' => 'no-cache, no-store, private',
                    'X-Accel-Buffering' => 'no',
                ])
            );
        } catch (DomainException $e) {
            return $this->domainErrorResponse($e, $activeCorrelationId);
        }
    }

    /**
     * Liveness and readiness health probe endpoint.
     */
    public function healthz(Request $request): JsonResponse
    {
        $activeCorrelationId = $this->generateCorrelationId();

        try {
            $headers = $this->extractHeaders($request, false);
            $activeCorrelationId = $headers['correlation_id'];

            $cbMetrics = $this->adapter->getCircuitBreaker()->getMetrics();
            $cacheStats = $this->extractCacheStats();
            $memoryMb = round(memory_get_usage(true) / 1048576, 2);
            $ceilingMb = (int) config('multi_currency_tax.memory_soft_ceiling_mb', 512);

            return $this->jsonResponse([
                'status' => 'ok',
                'healthy' => true,
                'feature_id' => MultiCurrencyAutomatedTaxGstSchema::FEATURE_ID,
                'canonical_owner' => MultiCurrencyAutomatedTaxGstSchema::CANONICAL_OWNER,
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'sidecar_mode' => $this->adapter->getMode(),
                'circuit_breaker' => $cbMetrics,
                'cache_stats' => $cacheStats,
                'memory_usage_mb' => $memoryMb,
                'memory_soft_ceiling_mb' => $ceilingMb,
                'correlation_id' => $activeCorrelationId,
                'error_envelope' => null,
                'totals' => [],
                'line_results' => [],
                'pipeline_metrics' => [],
            ], 200, $activeCorrelationId);
        } catch (DomainException $e) {
            return $this->domainErrorResponse($e, $activeCorrelationId);
        }
    }

    /**
     * Extract and strictly validate incoming request headers.
     *
     * @return array{
     *     tenant_id: string|null,
     *     actor_role: string|null,
     *     idempotency_key: string|null,
     *     correlation_id: string,
     *     zed_token: string|null
     * }
     * @throws DomainException
     */
    private function extractHeaders(Request $request, bool $requireIdempotencyKey): array
    {
        $tenantId = $this->readValidatedHeader($request, 'X-Tenant-Id', self::MAX_TENANT_ID_LENGTH);
        $actorRole = $this->readValidatedHeader($request, 'X-Actor-Role', self::MAX_ACTOR_ROLE_LENGTH);
        if ($actorRole === null) {
            $actorRole = $this->readValidatedHeader($request, 'X-Actor-Roles', self::MAX_ACTOR_ROLE_LENGTH);
        }
        $idempotencyKey = $this->readValidatedHeader($request, 'Idempotency-Key', self::MAX_IDEMPOTENCY_KEY_LENGTH);
        $correlationId = $this->readValidatedHeader($request, 'X-Correlation-Id', self::MAX_CORRELATION_ID_LENGTH);

        $zedToken = $this->readValidatedHeader($request, 'ZedToken', self::MAX_ZED_TOKEN_LENGTH);
        if ($zedToken === null) {
            $zedToken = $this->readValidatedHeader($request, 'X-Zed-Token', self::MAX_ZED_TOKEN_LENGTH);
        }

        if ($requireIdempotencyKey && ($idempotencyKey === null || $idempotencyKey === '')) {
            throw new DomainException(
                'Idempotency-Key header is required.',
                'MISSING_IDEMPOTENCY_KEY',
                400
            );
        }

        return [
            'tenant_id' => $tenantId,
            'actor_role' => $actorRole,
            'idempotency_key' => $idempotencyKey,
            'correlation_id' => ($correlationId !== null && $correlationId !== '')
                ? $correlationId
                : $this->generateCorrelationId(),
            'zed_token' => $zedToken,
        ];
    }

    /**
     * @throws DomainException
     */
    private function readValidatedHeader(Request $request, string $headerName, int $maxLength): ?string
    {
        $raw = $request->headers->get($headerName);
        if ($raw === null) {
            return null;
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
            throw new DomainException(
                sprintf('Header "%s" contains disallowed control characters.', $headerName),
                'INVALID_HEADER',
                422,
                ['header' => $headerName]
            );
        }

        if (strlen($raw) > $maxLength) {
            throw new DomainException(
                sprintf('Header "%s" exceeds maximum allowed length of %d bytes.', $headerName, $maxLength),
                'HEADER_TOO_LONG',
                422,
                ['header' => $headerName, 'max_length' => $maxLength]
            );
        }

        $trimmed = trim($raw);

        return $trimmed === '' ? null : $trimmed;
    }

    /**
     * @throws DomainException
     */
    private function validateExecutionId(string $executionId): void
    {
        if (
            $executionId === ''
            || strlen($executionId) > self::MAX_EXECUTION_ID_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $executionId) === 1
        ) {
            throw new DomainException(
                'Execution ID is invalid.',
                'INVALID_EXECUTION_ID',
                400
            );
        }
    }

    /**
     * Format persisted state model into the canonical OpenAPI response payload.
     *
     * @return array<string, mixed>
     */
    private function formatStateResponse(MultiCurrencyTaxState $record, string $correlationId, bool $replayed = false): array
    {
        $decoded = $record->getDecodedPayload();
        $payloadNode = is_array($decoded['payload'] ?? null) ? $decoded['payload'] : $decoded;
        $errorEnvelope = is_array($decoded['error_envelope'] ?? null)
            ? $decoded['error_envelope']
            : null;
        $totals = is_array($payloadNode['totals'] ?? null)
            ? $payloadNode['totals']
            : [];
        $lineResults = is_array($payloadNode['line_results'] ?? null)
            ? $payloadNode['line_results']
            : [];
        $pipelineMetrics = is_array($payloadNode['pipeline_metrics'] ?? null)
            ? $payloadNode['pipeline_metrics']
            : [];
        $cacheStats = is_array($payloadNode['cache_stats'] ?? null)
            ? $payloadNode['cache_stats']
            : $this->extractCacheStats();

        return [
            'execution_id' => $record->execution_id,
            'tenant_id' => $record->tenant_id,
            'idempotency_key' => $record->idempotency_key,
            'status' => $record->status,
            'schema_version' => $record->schema_version,
            'feature_id' => MultiCurrencyAutomatedTaxGstSchema::FEATURE_ID,
            'canonical_owner' => MultiCurrencyAutomatedTaxGstSchema::CANONICAL_OWNER,
            'version' => (int) $record->version,
            'replayed' => $replayed,
            'request_fingerprint' => $record->request_fingerprint,
            'previous_checksum' => $record->previous_checksum,
            'audit_checksum' => $record->audit_checksum,
            'correlation_id' => $record->correlation_id ?? $correlationId,
            'zed_token' => $record->zed_token,
            'degraded_fallback_used' => (bool) $record->degraded_fallback_used,
            'error_envelope' => $errorEnvelope,
            'totals' => $totals,
            'line_results' => $lineResults,
            'pipeline_metrics' => $pipelineMetrics,
            'cache_stats' => $cacheStats,
            'created_at' => $record->created_at?->toIso8601String(),
            'updated_at' => $record->updated_at?->toIso8601String(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function extractCacheStats(): array
    {
        return $this->service->getCache()->stats();
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, string> $extraHeaders
     */
    private function jsonResponse(
        array $payload,
        int $status,
        string $correlationId,
        array $extraHeaders = []
    ): JsonResponse {
        return response()->json(
            $payload,
            $status,
            array_merge($this->standardHeaders($correlationId), $extraHeaders)
        );
    }

    private function domainErrorResponse(DomainException $exception, string $correlationId): JsonResponse
    {
        $httpStatus = $exception->getHttpStatus();
        $errorCode = $exception->getErrorCode();
        $details = $exception->getDetails();
        $retryable = $exception->isRetryable();

        return $this->jsonResponse([
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'feature_id' => MultiCurrencyAutomatedTaxGstSchema::FEATURE_ID,
            'canonical_owner' => MultiCurrencyAutomatedTaxGstSchema::CANONICAL_OWNER,
            'code' => $errorCode,
            'error' => $errorCode,
            'message' => $exception->getMessage(),
            'retryable' => $retryable,
            'details' => $details === [] ? null : $details,
            'error_envelope' => [
                'code' => $errorCode,
                'retryable' => $retryable,
                'degraded_fallback_used' => false,
                'correlation_id' => $correlationId,
            ],
            'correlation_id' => $correlationId,
        ], $httpStatus, $correlationId);
    }

    /**
     * @return array<string, string>
     */
    private function standardHeaders(string $correlationId): array
    {
        return [
            'X-Correlation-Id' => $correlationId,
            'X-Schema-Version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'X-Feature-Owner' => MultiCurrencyAutomatedTaxGstSchema::CANONICAL_OWNER,
        ];
    }

    private function generateCorrelationId(): string
    {
        return 'corr-' . Str::uuid()->toString();
    }
}
