<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\R26CrmSyncExecuteRequest;
use App\Http\Requests\R26CrmSyncTransitionRequest;
use App\Models\R26CrmSyncState;
use App\Repositories\R26CrmSyncStateRepository;
use Core\R26\DomainException;
use Core\R26\R26CrmDealToInvoiceAutoSyncAdapter;
use Core\R26\R26CrmDealToInvoiceAutoSyncService;
use Core\R26\TenantAuthorizer;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\Exception\HttpException;

class R26CrmSyncController extends Controller
{
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const FEATURE_ID = 'R20-F04';
    private const CANONICAL_OWNER = 'R20';
    private const CLOUDEVENTS_TYPE = 'com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1';

    public function __construct(
        private readonly R26CrmDealToInvoiceAutoSyncService $service,
        private readonly R26CrmSyncStateRepository $repository,
        private readonly R26CrmDealToInvoiceAutoSyncAdapter $adapter,
        private readonly TenantAuthorizer $authorizer = new TenantAuthorizer()
    ) {
    }

    public function execute(R26CrmSyncExecuteRequest $request): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $actorTenantId = $this->extractHeader($request, ['X-Tenant-Id', 'X-Actor-Tenant-Id']);
        $actorRole = $this->extractRoles($request);
        $zedToken = $this->extractHeader($request, ['X-Zed-Token']);

        try {
            $auth = $this->authorizer->authorize('execute', $actorTenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $idempotencyKey = $this->extractHeader($request, ['Idempotency-Key', 'X-Idempotency-Key']);
        if ($idempotencyKey === null || $idempotencyKey === '' || strlen($idempotencyKey) > 255 || preg_match('/[\r\n]/', $idempotencyKey) === 1) {
            return $this->errorResponse(
                422,
                'INVALID_IDEMPOTENCY_KEY',
                'A valid Idempotency-Key header is required.',
                $correlationId
            );
        }

        $rawPayload = $request->all();
        $simulateOutage = $this->shouldSimulateProviderOutage($request, $rawPayload);
        $cleanPayload = $rawPayload;
        unset($cleanPayload['simulate_provider_outage'], $cleanPayload['simulate_provider_unavailable'], $cleanPayload['force_fallback']);
        if ($simulateOutage) {
            $cleanPayload['force_fallback'] = true;
        }

        return $this->performIdempotentSync(
            $auth['tenant_id'],
            $idempotencyKey,
            $cleanPayload,
            $correlationId,
            $zedToken,
            $simulateOutage
        );
    }

    public function show(Request $request, string $executionId): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $actorTenantId = $this->extractHeader($request, ['X-Tenant-Id', 'X-Actor-Tenant-Id']);
        $actorRole = $this->extractRoles($request);
        $zedToken = $this->extractHeader($request, ['X-Zed-Token']);

        try {
            $this->authorizer->authorize('read', $actorTenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $state = $this->repository->findByExecutionId($executionId);
        if ($state === null) {
            return $this->errorResponse(
                404,
                'EXECUTION_NOT_FOUND',
                'Sync execution state was not found.',
                $correlationId
            );
        }

        try {
            $this->authorizer->authorize('read', $actorTenantId, $actorRole, $state->tenant_id, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        return response()->json(
            $this->buildStateEnvelope($state, $correlationId, false),
            200,
            ['X-Correlation-Id' => $correlationId]
        );
    }

    public function transition(R26CrmSyncTransitionRequest $request, string $executionId): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $actorTenantId = $this->extractHeader($request, ['X-Tenant-Id', 'X-Actor-Tenant-Id']);
        $actorRole = $this->extractRoles($request);
        $zedToken = $this->extractHeader($request, ['X-Zed-Token']);

        try {
            $this->authorizer->authorize('transition', $actorTenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $state = $this->repository->findByExecutionId($executionId);
        if ($state === null) {
            return $this->errorResponse(
                404,
                'EXECUTION_NOT_FOUND',
                'Sync execution state was not found.',
                $correlationId
            );
        }

        try {
            $this->authorizer->authorize('transition', $actorTenantId, $actorRole, $state->tenant_id, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $rawExpectedVersion = $request->input('expected_version');
        if (
            is_bool($rawExpectedVersion)
            || (!is_int($rawExpectedVersion) && !(is_string($rawExpectedVersion) && ctype_digit($rawExpectedVersion)))
        ) {
            return $this->errorResponse(
                422,
                'INVALID_EXPECTED_VERSION',
                'expected_version must be a positive integer.',
                $correlationId
            );
        }

        $expectedVersion = (int) $rawExpectedVersion;
        if ($expectedVersion < 1) {
            return $this->errorResponse(
                422,
                'INVALID_EXPECTED_VERSION',
                'expected_version must be a positive integer.',
                $correlationId
            );
        }

        if ($expectedVersion !== $state->version) {
            return $this->errorResponse(
                409,
                'OPTIMISTIC_LOCK_CONFLICT',
                'State version conflict detected; reload latest version and retry.',
                $correlationId
            );
        }

        try {
            $transitionResult = $this->service->computeTransition(
                $state->tenant_id,
                $state->idempotency_key,
                $state->status,
                $state->audit_checksum,
                $state->getDecodedPayload(),
                $request->all(),
                $correlationId
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        } catch (InvalidArgumentException $exception) {
            return $this->errorResponse(422, 'VALIDATION_ERROR', $exception->getMessage(), $correlationId);
        }

        $nextStatus = (string) ($transitionResult['status'] ?? $state->status);
        $nextPayload = $this->extractPersistedPayload($transitionResult, $state->getDecodedPayload());
        $existingCheckpoints = is_array($state->getDecodedPayload()['checkpoints'] ?? null)
            ? $state->getDecodedPayload()['checkpoints']
            : [];
        if (is_array($transitionResult['checkpoint'] ?? null)) {
            $existingCheckpoints[] = $transitionResult['checkpoint'];
        }
        $nextPayload['checkpoints'] = $existingCheckpoints;
        if (is_string($transitionResult['audit_checksum'] ?? null) && $transitionResult['audit_checksum'] !== '') {
            $nextPayload['audit_checksum'] = $transitionResult['audit_checksum'];
        }
        $encodedPayload = json_encode($nextPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encodedPayload === false) {
            return $this->errorResponse(500, 'SERIALIZATION_ERROR', 'Failed to encode transitioned state payload.', $correlationId);
        }

        $previousChecksum = is_string($transitionResult['previous_checksum'] ?? null)
            ? $transitionResult['previous_checksum']
            : $state->audit_checksum;
        $auditChecksum = is_string($transitionResult['audit_checksum'] ?? null) && $transitionResult['audit_checksum'] !== ''
            ? $transitionResult['audit_checksum']
            : hash('sha256', $previousChecksum . '|' . $nextStatus . '|' . $encodedPayload);

        try {
            $updated = $this->repository->atomicTransition(
                $state->tenant_id,
                $state->execution_id,
                $expectedVersion,
                [
                    'status' => $nextStatus,
                    'payload_json' => $encodedPayload,
                    'previous_checksum' => $previousChecksum,
                    'audit_checksum' => $auditChecksum,
                    'correlation_id' => $correlationId,
                    'zed_token' => $zedToken ?? $state->zed_token,
                ]
            );
        } catch (HttpException $exception) {
            if ($exception->getStatusCode() === 409) {
                return $this->errorResponse(
                    409,
                    'OPTIMISTIC_LOCK_CONFLICT',
                    'State version conflict detected; reload latest version and retry.',
                    $correlationId
                );
            }

            throw $exception;
        }

        return response()->json(
            $this->buildStateEnvelope($updated, $correlationId, false),
            200,
            ['X-Correlation-Id' => $correlationId]
        );
    }

    public function stream(Request $request, string $executionId): StreamedResponse|JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $actorTenantId = $this->extractHeader($request, ['X-Tenant-Id', 'X-Actor-Tenant-Id']);
        $actorRole = $this->extractRoles($request);
        $zedToken = $this->extractHeader($request, ['X-Zed-Token']);

        try {
            $this->authorizer->authorize('stream', $actorTenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $state = $this->repository->findByExecutionId($executionId);
        if ($state === null) {
            return $this->errorResponse(
                404,
                'EXECUTION_NOT_FOUND',
                'Sync execution state was not found.',
                $correlationId
            );
        }

        try {
            $this->authorizer->authorize('stream', $actorTenantId, $actorRole, $state->tenant_id, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $frames = $this->service->buildSseFrames(
            $state->execution_id,
            $state->tenant_id,
            $correlationId,
            $state->getDecodedPayload(),
            $state->status,
            $state->audit_checksum,
            $state->degraded_fallback_used
        );

        return new StreamedResponse(
            function () use ($frames, $state, $correlationId): void {
                if ($frames === []) {
                    $fallbackFrame = [
                        'specversion' => '1.0',
                        'type' => self::CLOUDEVENTS_TYPE,
                        'source' => '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync/' . $state->execution_id,
                        'id' => $state->execution_id,
                        'time' => gmdate('Y-m-d\TH:i:s\Z'),
                        'datacontenttype' => 'application/json',
                        'data' => [
                            'execution_id' => $state->execution_id,
                            'tenant_id' => $state->tenant_id,
                            'status' => $state->status,
                            'audit_checksum' => $state->audit_checksum,
                            'correlation_id' => $correlationId,
                            'degraded_fallback_used' => $state->degraded_fallback_used,
                        ],
                    ];
                    $encoded = json_encode($fallbackFrame, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                    echo 'id: ' . $state->execution_id . "\n";
                    echo 'event: ' . self::CLOUDEVENTS_TYPE . "\n";
                    echo 'data: ' . ($encoded !== false ? $encoded : '{}') . "\n\n";
                    if (ob_get_level() > 0) {
                        @ob_flush();
                    }
                    flush();

                    return;
                }

                foreach ($frames as $frame) {
                    if ($frame['raw'] !== '') {
                        echo rtrim($frame['raw'], "\r\n") . "\n\n";
                    } else {
                        $eventId = $frame['id'] !== '' ? $frame['id'] : $state->execution_id;
                        $eventType = $frame['event'] !== '' ? $frame['event'] : self::CLOUDEVENTS_TYPE;
                        $encoded = json_encode($frame['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                        echo 'id: ' . $eventId . "\n";
                        echo 'event: ' . $eventType . "\n";
                        echo 'data: ' . ($encoded !== false ? $encoded : '{}') . "\n\n";
                    }

                    if (ob_get_level() > 0) {
                        @ob_flush();
                    }
                    flush();
                }
            },
            200,
            [
                'Content-Type' => 'text/event-stream; charset=utf-8',
                'Cache-Control' => 'no-cache, no-store, must-revalidate',
                'Connection' => 'keep-alive',
                'X-Accel-Buffering' => 'no',
                'X-Correlation-Id' => $correlationId,
            ]
        );
    }

    public function webhook(Request $request): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $rawBody = $request->getContent();
        $signatureHeader = $this->extractHeader($request, ['X-R26-Signature', 'X-Webhook-Signature', 'X-Signature-256']);
        $secret = (string) config('r26_crm_sync.webhook_secret', '');

        if (
            $signatureHeader === null
            || $secret === ''
            || !$this->service->verifyWebhookSignature($rawBody, $signatureHeader, $secret)
        ) {
            return $this->errorResponse(
                401,
                'INVALID_WEBHOOK_SIGNATURE',
                'Webhook signature is missing or invalid.',
                $correlationId
            );
        }

        if (trim($rawBody) === '') {
            return $this->errorResponse(
                422,
                'INVALID_JSON_PAYLOAD',
                'Webhook body must be a non-empty JSON object.',
                $correlationId
            );
        }
        $decoded = json_decode($rawBody, true);
        if (!is_array($decoded)) {
            return $this->errorResponse(
                422,
                'INVALID_JSON_PAYLOAD',
                'Webhook payload must be a valid JSON object.',
                $correlationId
            );
        }
        $payload = $decoded;

        $headerTenantId = $this->extractHeader($request, ['X-Tenant-Id', 'X-Actor-Tenant-Id']);
        $signedTenantId = is_string($payload['tenant_id'] ?? null) && trim($payload['tenant_id']) !== ''
            ? trim($payload['tenant_id'])
            : null;
        if ($signedTenantId !== null && $headerTenantId !== null && !hash_equals($signedTenantId, $headerTenantId)) {
            return $this->errorResponse(
                403,
                'CROSS_TENANT_ACCESS_DENIED',
                'Webhook tenant header does not match signed payload tenant_id.',
                $correlationId
            );
        }
        $actorTenantId = $signedTenantId ?? $headerTenantId;

        $hasExplicitRoleHeader = $request->headers->has('X-Actor-Role')
            || $request->headers->has('X-Tenant-Role')
            || $request->headers->has('X-Role');
        $actorRole = $hasExplicitRoleHeader ? $this->extractRoles($request) : 'crm_sync_operator';
        $zedToken = $this->extractHeader($request, ['X-Zed-Token']);

        try {
            $auth = $this->authorizer->authorize('webhook', $actorTenantId, $actorRole, null, $zedToken);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }

        $idempotencyKey = null;
        if (is_string($payload['idempotency_key'] ?? null) && trim($payload['idempotency_key']) !== '') {
            $idempotencyKey = trim($payload['idempotency_key']);
        } elseif (is_string($payload['event_id'] ?? null) && trim($payload['event_id']) !== '') {
            $idempotencyKey = trim($payload['event_id']);
        } else {
            $idempotencyKey = $this->extractHeader($request, ['Idempotency-Key', 'X-Idempotency-Key', 'X-R26-Delivery-Id']);
        }

        if ($idempotencyKey === null || $idempotencyKey === '' || strlen($idempotencyKey) > 255 || preg_match('/[\r\n]/', $idempotencyKey) === 1) {
            return $this->errorResponse(
                422,
                'INVALID_IDEMPOTENCY_KEY',
                'A valid idempotency key is required for webhook processing.',
                $correlationId
            );
        }

        $simulateOutage = $this->shouldSimulateProviderOutage($request, $payload);
        $cleanPayload = $payload;
        unset($cleanPayload['simulate_provider_outage'], $cleanPayload['simulate_provider_unavailable'], $cleanPayload['force_fallback']);
        if ($simulateOutage) {
            $cleanPayload['force_fallback'] = true;
        }

        return $this->performIdempotentSync(
            $auth['tenant_id'],
            $idempotencyKey,
            $cleanPayload,
            $correlationId,
            $zedToken,
            $simulateOutage
        );
    }

    public function healthz(Request $request): JsonResponse
    {
        $correlationId = $this->resolveCorrelationId($request);
        $probe = $this->adapter->probeHealth($correlationId);

        return response()->json(
            [
                'schema_version' => self::SCHEMA_VERSION,
                'feature_id' => self::FEATURE_ID,
                'canonical_owner' => self::CANONICAL_OWNER,
                'status' => (string) ($probe['status'] ?? 'ok'),
                'mode' => (string) ($probe['mode'] ?? $this->adapter->getMode()),
                'degraded_fallback_used' => (bool) ($probe['degraded_fallback_used'] ?? false),
                'circuit_breaker' => $probe['circuit_breaker'] ?? $this->adapter->getCircuitBreaker()->getMetrics(),
                'correlation_id' => $correlationId,
            ],
            200,
            ['X-Correlation-Id' => $correlationId]
        );
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function performIdempotentSync(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        string $correlationId,
        ?string $zedToken,
        bool $simulateOutage
    ): JsonResponse {
        /** @var array<string, mixed>|null $sidecarOutcome */
        $sidecarOutcome = null;

        $sidecarDispatcher = function (array $context) use ($correlationId, $simulateOutage, &$sidecarOutcome): array {
            if ($simulateOutage) {
                $sidecarOutcome = [
                    'ok' => false,
                    'status' => 'UNAVAILABLE',
                    'reason' => 'simulated_provider_outage',
                    'mode' => R26CrmDealToInvoiceAutoSyncAdapter::MODE_DEGRADED,
                    'degraded_fallback_used' => true,
                    'provider_unavailable' => true,
                    'error_envelope' => $this->adapter->buildErrorEnvelope($correlationId, true, true),
                    'attempts' => 0,
                    'http_status' => 503,
                    'correlation_id' => $correlationId,
                    'circuit_breaker' => $this->adapter->getCircuitBreaker()->getMetrics(),
                    'data' => null,
                ];

                return $sidecarOutcome;
            }

            $sidecarOutcome = $this->adapter->dispatch($context, $correlationId);

            return $sidecarOutcome;
        };

        try {
            $syncResult = $this->service->executeSync(
                $tenantId,
                $idempotencyKey,
                $payload,
                $correlationId,
                $sidecarDispatcher
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        } catch (InvalidArgumentException $exception) {
            return $this->errorResponse(422, 'VALIDATION_ERROR', $exception->getMessage(), $correlationId);
        }

        $degradedFallbackUsed = (bool) ($syncResult['degraded_fallback_used'] ?? false)
            || (bool) ($sidecarOutcome['degraded_fallback_used'] ?? false)
            || $simulateOutage;

        $providerUnavailable = (bool) ($syncResult['provider_unavailable'] ?? false)
            || (bool) ($sidecarOutcome['provider_unavailable'] ?? false)
            || $degradedFallbackUsed;

        $errorEnvelope = null;
        if (is_array($syncResult['provider_error'] ?? null)) {
            $errorEnvelope = $syncResult['provider_error'];
        } elseif (is_array($syncResult['error_envelope'] ?? null)) {
            $errorEnvelope = $syncResult['error_envelope'];
        } elseif (is_array($sidecarOutcome['error_envelope'] ?? null)) {
            $errorEnvelope = $sidecarOutcome['error_envelope'];
        } elseif ($providerUnavailable) {
            $errorEnvelope = $this->adapter->buildErrorEnvelope($correlationId, true, true);
        }

        $persistedPayload = $this->extractPersistedPayload($syncResult, $payload);
        $encodedPayload = json_encode($persistedPayload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encodedPayload === false) {
            return $this->errorResponse(500, 'SERIALIZATION_ERROR', 'Failed to encode sync payload.', $correlationId);
        }

        $requestFingerprint = is_string($syncResult['request_fingerprint'] ?? null) && $syncResult['request_fingerprint'] !== ''
            ? $syncResult['request_fingerprint']
            : $this->computeRequestFingerprint($payload);

        $executionId = is_string($syncResult['execution_id'] ?? null) && $syncResult['execution_id'] !== ''
            ? $syncResult['execution_id']
            : 'exec_' . bin2hex(random_bytes(12));

        $status = is_string($syncResult['status'] ?? null) && $syncResult['status'] !== ''
            ? $syncResult['status']
            : ($degradedFallbackUsed ? 'DEGRADED_FALLBACK' : 'SYNCED');

        $schemaVersion = is_string($syncResult['schema_version'] ?? null) && $syncResult['schema_version'] !== ''
            ? $syncResult['schema_version']
            : self::SCHEMA_VERSION;

        $previousChecksum = $this->extractPreviousChecksum($syncResult);

        $auditChecksum = is_string($syncResult['audit_checksum'] ?? null) && $syncResult['audit_checksum'] !== ''
            ? $syncResult['audit_checksum']
            : hash('sha256', ($previousChecksum ?? '') . '|' . $status . '|' . $encodedPayload);

        $outcome = $this->repository->atomicIdempotentCreate([
            'execution_id' => $executionId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'schema_version' => $schemaVersion,
            'payload_json' => $encodedPayload,
            'request_fingerprint' => $requestFingerprint,
            'previous_checksum' => $previousChecksum,
            'audit_checksum' => $auditChecksum,
            'version' => 1,
            'correlation_id' => $correlationId,
            'zed_token' => $zedToken,
            'degraded_fallback_used' => $degradedFallbackUsed,
        ]);

        if ($outcome['conflict']) {
            return $this->errorResponse(
                409,
                'IDEMPOTENCY_CONFLICT',
                'Idempotency key was already used with a different request payload.',
                $correlationId
            );
        }

        $httpStatus = $outcome['created'] ? 201 : 200;

        return response()->json(
            $this->buildStateEnvelope(
                $outcome['state'],
                $correlationId,
                $outcome['replayed'],
                $outcome['replayed'] ? null : $errorEnvelope,
                $outcome['replayed'] ? null : $providerUnavailable
            ),
            $httpStatus,
            ['X-Correlation-Id' => $correlationId]
        );
    }

    /**
     * @param array<string, mixed>|null $errorEnvelope
     * @return array<string, mixed>
     */
    private function buildStateEnvelope(
        R26CrmSyncState $state,
        string $correlationId,
        bool $replayed,
        ?array $errorEnvelope = null,
        ?bool $providerUnavailable = null
    ): array {
        $isProviderUnavailable = $providerUnavailable ?? $state->degraded_fallback_used;
        $resolvedErrorEnvelope = $errorEnvelope;
        if ($resolvedErrorEnvelope === null && $state->degraded_fallback_used) {
            $decoded = $state->getDecodedPayload();
            if (is_array($decoded['provider_error'] ?? null)) {
                $resolvedErrorEnvelope = $decoded['provider_error'];
            } else {
                $resolvedErrorEnvelope = $this->adapter->buildErrorEnvelope($correlationId, true, true);
            }
        }

        return [
            'schema_version' => $state->schema_version !== '' ? $state->schema_version : self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'execution_id' => $state->execution_id,
            'tenant_id' => $state->tenant_id,
            'idempotency_key' => $state->idempotency_key,
            'status' => $state->status,
            'version' => $state->version,
            'previous_checksum' => $state->previous_checksum,
            'audit_checksum' => $state->audit_checksum,
            'correlation_id' => $correlationId,
            'zed_token' => $state->zed_token,
            'degraded_fallback_used' => $state->degraded_fallback_used,
            'replayed' => $replayed,
            'error_envelope' => $resolvedErrorEnvelope,
            'provider_unavailable' => $isProviderUnavailable,
            'data' => $state->getDecodedPayload(),
        ];
    }

    private function domainErrorResponse(DomainException $exception, string $correlationId): JsonResponse
    {
        $envelope = $exception->toErrorEnvelope($correlationId);

        return response()->json(
            [
                'schema_version' => self::SCHEMA_VERSION,
                'feature_id' => self::FEATURE_ID,
                'canonical_owner' => self::CANONICAL_OWNER,
                'correlation_id' => $correlationId,
                'error' => $envelope,
                'error_envelope' => $envelope,
                'error_code' => $exception->getErrorCode(),
                'message' => $exception->getMessage(),
            ],
            $exception->getHttpStatus(),
            ['X-Correlation-Id' => $correlationId]
        );
    }

    private function errorResponse(
        int $httpStatus,
        string $errorCode,
        string $message,
        string $correlationId,
        bool $retryable = false
    ): JsonResponse {
        $envelope = [
            'code' => $errorCode,
            'error_code' => $errorCode,
            'message' => $message,
            'http_status' => $httpStatus,
            'retryable' => $retryable,
            'correlation_id' => $correlationId,
        ];

        return response()->json(
            [
                'schema_version' => self::SCHEMA_VERSION,
                'feature_id' => self::FEATURE_ID,
                'canonical_owner' => self::CANONICAL_OWNER,
                'correlation_id' => $correlationId,
                'error' => $envelope,
                'error_envelope' => $envelope,
                'error_code' => $errorCode,
                'message' => $message,
            ],
            $httpStatus,
            ['X-Correlation-Id' => $correlationId]
        );
    }

    private function resolveCorrelationId(Request $request): string
    {
        $header = $this->extractHeader($request, ['X-Correlation-Id', 'X-Request-Id']);
        if ($header !== null && strlen($header) <= 128 && preg_match('/[\r\n]/', $header) !== 1) {
            return $header;
        }

        return 'corr_' . Str::uuid()->toString();
    }

    /**
     * @param list<string> $names
     */
    private function extractHeader(Request $request, array $names): ?string
    {
        foreach ($names as $name) {
            $value = $request->header($name);
            if (is_string($value) && trim($value) !== '') {
                return trim($value);
            }
        }

        return null;
    }

    /**
     * @return list<string>|string|null
     */
    private function extractRoles(Request $request): array|string|null
    {
        $raw = $this->extractHeader($request, ['X-Actor-Role', 'X-Tenant-Role', 'X-Role']);
        if ($raw === null) {
            return null;
        }

        if (!str_contains($raw, ',')) {
            return $raw;
        }

        $roles = array_values(array_filter(
            array_map('trim', explode(',', $raw)),
            static fn (string $role): bool => $role !== ''
        ));

        return $roles !== [] ? $roles : null;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function shouldSimulateProviderOutage(Request $request, array $payload): bool
    {
        if (!$this->isFaultInjectionAllowed()) {
            return false;
        }

        $candidates = [
            $payload['simulate_provider_outage'] ?? null,
            $payload['simulate_provider_unavailable'] ?? null,
            $request->header('X-Simulate-Provider-Outage'),
            $request->header('X-Simulate-Provider-Unavailable'),
        ];

        foreach ($candidates as $candidate) {
            if ($candidate === true) {
                return true;
            }
            if (is_string($candidate) && filter_var($candidate, FILTER_VALIDATE_BOOLEAN) === true) {
                return true;
            }
            if ($candidate === 1) {
                return true;
            }
        }

        return false;
    }

    private function isFaultInjectionAllowed(): bool
    {
        if (app()->isProduction()) {
            return false;
        }

        $configured = config('r26_crm_sync.allow_fault_injection');
        if (is_bool($configured)) {
            return $configured;
        }

        if (is_string($configured) && trim($configured) !== '') {
            $parsed = filter_var($configured, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($parsed !== null) {
                return $parsed;
            }
        }

        return app()->environment(['local', 'testing']);
    }

    /**
     * @param array<string, mixed> $result
     * @param array<string, mixed> $fallback
     * @return array<string, mixed>
     */
    private function extractPersistedPayload(array $result, array $fallback): array
    {
        if (is_array($result['persisted_payload'] ?? null)) {
            return $result['persisted_payload'];
        }
        if (is_array($result['payload'] ?? null)) {
            return $result['payload'];
        }
        if (is_array($result['data'] ?? null)) {
            return $result['data'];
        }
        if (isset($result['invoice_draft']) || isset($result['extraction'])) {
            return $result;
        }

        return $fallback;
    }

    /**
     * @param array<string, mixed> $result
     */
    private function extractPreviousChecksum(array $result): ?string
    {
        if (is_string($result['previous_checksum'] ?? null) && $result['previous_checksum'] !== '') {
            return $result['previous_checksum'];
        }

        if (is_array($result['checkpoints'] ?? null) && $result['checkpoints'] !== []) {
            $lastCheckpoint = end($result['checkpoints']);
            if (is_array($lastCheckpoint) && is_string($lastCheckpoint['previous_checksum'] ?? null)) {
                return $lastCheckpoint['previous_checksum'];
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function computeRequestFingerprint(array $payload): string
    {
        $canonical = $this->canonicalizeArray($payload);
        $encoded = json_encode($canonical, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return hash('sha256', $encoded !== false ? $encoded : '');
    }

    /**
     * @param array<mixed> $data
     * @return array<mixed>
     */
    private function canonicalizeArray(array $data): array
    {
        if (!array_is_list($data)) {
            ksort($data);
        }

        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = $this->canonicalizeArray($value);
            }
        }

        return $data;
    }
}
