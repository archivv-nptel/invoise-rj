<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Http\Requests\RecurringDunningExecuteRequest;
use App\Http\Requests\RecurringDunningTransitionRequest;
use App\Models\RecurringDunningState;
use App\Repositories\RecurringDunningStateRepository;
use Core\Recurring\DomainException;
use Core\Recurring\RecurringSubscriptionUsageDunningAdapter;
use Core\Recurring\RecurringSubscriptionUsageDunningSchema;
use Core\Recurring\RecurringSubscriptionUsageDunningService;
use Core\Recurring\TenantAuthorizer;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use JsonException;
use Symfony\Component\HttpFoundation\StreamedResponse;

class RecurringDunningController extends Controller
{
    private const SCHEMA_VERSION = RecurringSubscriptionUsageDunningSchema::SCHEMA_VERSION;
    private const FEATURE_ID = RecurringSubscriptionUsageDunningSchema::FEATURE_ID;
    private const CANONICAL_OWNER = RecurringSubscriptionUsageDunningSchema::CANONICAL_OWNER;
    private const MAX_HEADER_LENGTH = 256;
    private const MAX_EXECUTION_ID_LENGTH = 64;

    private readonly TenantAuthorizer $authorizer;

    public function __construct(
        private readonly RecurringSubscriptionUsageDunningService $service,
        private readonly RecurringDunningStateRepository $repository,
        private readonly RecurringSubscriptionUsageDunningAdapter $adapter,
        ?TenantAuthorizer $authorizer = null
    ) {
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
    }

    public function execute(RecurringDunningExecuteRequest $request): JsonResponse
    {
        $correlationId = $this->resolveFallbackCorrelationId($request);

        try {
            $context = $this->extractActorContext($request);
            $correlationId = $context['correlation_id'];

            $this->authorizer->authorize(
                'execute',
                $context['tenant_id'],
                $context['actor_roles'],
                $context['tenant_id'],
                $context['zed_token']
            );

            /** @var array<string, mixed> $payload */
            $payload = $request->all();

            $allowFaultInjection = !app()->isProduction() && (bool) config(
                'recurring_dunning.allow_fault_injection',
                app()->environment(['local', 'testing'])
            );

            $simulateOutage = false;
            foreach (['simulate_provider_outage', 'simulate_provider_unavailable', 'provider_unavailable', 'force_degraded'] as $faultFlag) {
                if ($allowFaultInjection && !empty($payload[$faultFlag])) {
                    $simulateOutage = true;
                } elseif (!$allowFaultInjection) {
                    unset($payload[$faultFlag]);
                }
            }

            $idempotencyKey = $this->extractIdempotencyKey($request, $payload);

            // Validate payload early so invalid schema_version/payload returns 422 before replay/conflict checks.
            $validation = $this->service->getSchema()->validateExecutePayload($payload);
            if (!$validation['valid']) {
                throw new DomainException(
                    'Execute payload validation failed.',
                    'VALIDATION_ERROR',
                    422,
                    ['errors' => $validation['errors']]
                );
            }

            $requestFingerprint = $this->computeRequestFingerprint($context['tenant_id'], $payload);

            $existing = $this->repository->findByTenantAndIdempotencyKey($context['tenant_id'], $idempotencyKey);
            if ($existing !== null) {
                if (!hash_equals($existing->request_fingerprint, $requestFingerprint)) {
                    throw new DomainException(
                        'Idempotency key already used with a different request payload.',
                        'IDEMPOTENCY_CONFLICT',
                        409,
                        [
                            'tenant_id' => $context['tenant_id'],
                            'idempotency_key' => $idempotencyKey,
                            'execution_id' => $existing->execution_id,
                        ],
                        false
                    );
                }

                return $this->stateJsonResponse($existing, $correlationId, 200, true);
            }

            $adapter = $this->adapter;
            $isMediaPdf = (bool) ($payload['is_media_pdf'] ?? false);
            $sidecarDispatcher = static function (array $dispatchPayload) use ($adapter, $correlationId, $simulateOutage, $isMediaPdf): array {
                return $adapter->dispatch(
                    array_merge($dispatchPayload, [
                        'operation' => 'execute',
                        'simulate_provider_outage' => $simulateOutage,
                        'is_media_pdf' => $isMediaPdf,
                    ]),
                    $correlationId
                );
            };

            $result = $this->service->executeSync(
                $context['tenant_id'],
                $idempotencyKey,
                $payload,
                $correlationId,
                $sidecarDispatcher
            );

            $executionId = 'r20f03_' . bin2hex(random_bytes(12));
            $status = (string) $result['status'];
            $schemaVersion = (string) $result['schema_version'];
            $servicePayload = $result['payload'];
            $lamportClock = max(1, (int) $servicePayload['lamport_clock']);
            $auditChecksum = (string) $result['audit_checksum'];
            $previousChecksum = (string) $result['previous_checksum'];
            $degradedFallbackUsed = (bool) $result['degraded_fallback_used'];

            $persistedPayload = array_merge($servicePayload, [
                'degraded_fallback_used' => $degradedFallbackUsed,
                'error_envelope' => $result['error_envelope'] ?? null,
                'adapter_mode' => $this->adapter->getMode(),
            ]);

            $encodedPayload = $this->encodeJson($persistedPayload);

            $created = $this->repository->atomicIdempotentCreate([
                'execution_id' => $executionId,
                'tenant_id' => $context['tenant_id'],
                'idempotency_key' => $idempotencyKey,
                'status' => $status,
                'schema_version' => $schemaVersion,
                'lamport_clock' => $lamportClock,
                'payload_json' => $encodedPayload,
                'request_fingerprint' => $requestFingerprint,
                'previous_checksum' => $previousChecksum,
                'audit_checksum' => $auditChecksum,
                'version' => 1,
                'correlation_id' => $correlationId,
                'zed_token' => $context['zed_token'],
                'degraded_fallback_used' => $degradedFallbackUsed,
            ]);

            if ($created['conflict']) {
                throw new DomainException(
                    'Idempotency key conflict detected during concurrent creation.',
                    'IDEMPOTENCY_CONFLICT',
                    409,
                    [
                        'tenant_id' => $context['tenant_id'],
                        'idempotency_key' => $idempotencyKey,
                        'execution_id' => $created['state']->execution_id,
                    ],
                    false
                );
            }

            $httpStatus = $created['replayed'] ? 200 : 201;

            return $this->stateJsonResponse($created['state'], $correlationId, $httpStatus, $created['replayed']);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }
    }

    public function show(Request $request, string $executionId): JsonResponse
    {
        $correlationId = $this->resolveFallbackCorrelationId($request);

        try {
            $context = $this->extractActorContext($request);
            $correlationId = $context['correlation_id'];
            $this->validateExecutionId($executionId);

            // Authorize BEFORE DB lookup
            $this->authorizer->authorize(
                'read',
                $context['tenant_id'],
                $context['actor_roles'],
                $context['tenant_id'],
                $context['zed_token']
            );

            $sinceClock = $this->extractSinceClock($request);

            $state = $this->repository->findByExecutionId($executionId);
            if ($state === null) {
                throw new DomainException(
                    'Recurring dunning execution not found.',
                    'NOT_FOUND',
                    404,
                    [
                        'execution_id' => $executionId,
                    ],
                    false
                );
            }

            // Fail-closed cross-tenant IDOR enforcement (403, zero victim tenant leak)
            $this->authorizer->authorize(
                'read',
                $context['tenant_id'],
                $context['actor_roles'],
                $state->tenant_id,
                $context['zed_token']
            );

            $decoded = $state->getDecodedPayload();
            $body = $this->formatStateEnvelope($state, $decoded, $correlationId, false);

            if ($sinceClock !== null) {
                $catchUp = $this->buildDeltaCatchUp($decoded, $sinceClock, $state->lamport_clock);
                $body['catch_up'] = $catchUp;
                $body['deltas'] = $catchUp['deltas'];
            }

            return response()
                ->json($body, 200)
                ->header('X-Correlation-ID', $correlationId);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }
    }

    public function transition(RecurringDunningTransitionRequest $request, string $executionId): JsonResponse
    {
        $correlationId = $this->resolveFallbackCorrelationId($request);

        try {
            $context = $this->extractActorContext($request);
            $correlationId = $context['correlation_id'];
            $this->validateExecutionId($executionId);

            // Authorize BEFORE DB lookup
            $this->authorizer->authorize(
                'transition',
                $context['tenant_id'],
                $context['actor_roles'],
                $context['tenant_id'],
                $context['zed_token']
            );

            $state = $this->repository->findByExecutionId($executionId);
            if ($state === null) {
                throw new DomainException(
                    'Recurring dunning execution not found.',
                    'NOT_FOUND',
                    404,
                    [
                        'execution_id' => $executionId,
                    ],
                    false
                );
            }

            // Fail-closed cross-tenant IDOR enforcement (403, zero victim tenant leak)
            $this->authorizer->authorize(
                'transition',
                $context['tenant_id'],
                $context['actor_roles'],
                $state->tenant_id,
                $context['zed_token']
            );

            /** @var array<string, mixed> $transitionInput */
            $transitionInput = $request->all();

            $expectedVersion = $state->version;
            if (array_key_exists('expected_version', $transitionInput) && $transitionInput['expected_version'] !== null) {
                $rawVersion = $transitionInput['expected_version'];
                if (!is_int($rawVersion) && !(is_string($rawVersion) && ctype_digit($rawVersion))) {
                    throw new DomainException(
                        'expected_version must be a positive integer.',
                        'INVALID_EXPECTED_VERSION',
                        422,
                        ['field' => 'expected_version']
                    );
                }
                $expectedVersion = (int) $rawVersion;
                if ($expectedVersion < 1) {
                    throw new DomainException(
                        'expected_version must be at least 1.',
                        'INVALID_EXPECTED_VERSION',
                        422,
                        ['field' => 'expected_version']
                    );
                }
            }

            $currentPayload = $state->getDecodedPayload();
            $computed = $this->service->computeTransition(
                $context['tenant_id'],
                $state->idempotency_key,
                $state->status,
                $state->audit_checksum,
                $currentPayload,
                $transitionInput,
                $correlationId
            );

            $nextStatus = (string) $computed['status'];
            $nextPayload = $computed['payload'];
            $nextClock = max($state->lamport_clock + 1, (int) ($nextPayload['lamport_clock'] ?? ($state->lamport_clock + 1)));
            $nextPreviousChecksum = (string) $computed['previous_checksum'];
            $nextAuditChecksum = (string) $computed['audit_checksum'];
            $encodedPayload = $this->encodeJson($nextPayload);

            $updated = $this->repository->atomicTransition(
                $context['tenant_id'],
                $executionId,
                $expectedVersion,
                [
                    'status' => $nextStatus,
                    'lamport_clock' => $nextClock,
                    'payload_json' => $encodedPayload,
                    'previous_checksum' => $nextPreviousChecksum,
                    'audit_checksum' => $nextAuditChecksum,
                    'correlation_id' => $correlationId,
                    'zed_token' => $context['zed_token'] ?? $state->zed_token,
                ]
            );

            return $this->stateJsonResponse($updated, $correlationId, 200, false);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }
    }

    public function stream(Request $request, string $executionId): StreamedResponse|JsonResponse
    {
        $correlationId = $this->resolveFallbackCorrelationId($request);

        try {
            $context = $this->extractActorContext($request);
            $correlationId = $context['correlation_id'];
            $this->validateExecutionId($executionId);

            // Authorize 'stream' BEFORE DB lookup
            $this->authorizer->authorize(
                'stream',
                $context['tenant_id'],
                $context['actor_roles'],
                $context['tenant_id'],
                $context['zed_token']
            );

            $sinceClock = $this->extractSinceClock($request);

            $state = $this->repository->findByExecutionId($executionId);
            if ($state === null) {
                throw new DomainException(
                    'Recurring dunning execution not found.',
                    'NOT_FOUND',
                    404,
                    [
                        'execution_id' => $executionId,
                    ],
                    false
                );
            }

            // Fail-closed cross-tenant IDOR enforcement (403, zero victim tenant leak)
            $this->authorizer->authorize(
                'stream',
                $context['tenant_id'],
                $context['actor_roles'],
                $state->tenant_id,
                $context['zed_token']
            );

            $frames = $this->service->buildSseFrames(
                $state->execution_id,
                $state->tenant_id,
                $correlationId,
                $state->getDecodedPayload(),
                $state->status,
                $state->audit_checksum,
                $state->degraded_fallback_used,
                $sinceClock ?? 0
            );

            return new StreamedResponse(
                static function () use ($frames): void {
                    foreach ($frames as $frame) {
                        $eventId = $frame['id'];
                        $eventName = $frame['event'];
                        $encoded = json_encode($frame['data'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '{}';

                        echo 'id: ' . $eventId . "\n";
                        echo 'event: ' . $eventName . "\n";
                        echo 'data: ' . $encoded . "\n\n";

                        if (ob_get_level() > 0) {
                            @ob_flush();
                        }
                        flush();
                    }
                },
                200,
                [
                    'Content-Type' => 'text/event-stream; charset=UTF-8',
                    'Cache-Control' => 'no-cache, no-store, must-revalidate',
                    'Connection' => 'keep-alive',
                    'X-Accel-Buffering' => 'no',
                    'X-Correlation-ID' => $correlationId,
                ]
            );
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }
    }

    public function healthz(Request $request): JsonResponse
    {
        $correlationId = $this->resolveFallbackCorrelationId($request);

        try {
            $rawCorrelation = $request->header('X-Correlation-ID');
            if ($rawCorrelation !== null) {
                $correlationId = $this->sanitizeHeaderValue('X-Correlation-ID', $rawCorrelation, 128);
            }

            $probe = $this->adapter->probeHealth($correlationId);

            return response()
                ->json([
                    'schema_version' => self::SCHEMA_VERSION,
                    'feature_id' => self::FEATURE_ID,
                    'canonical_owner' => self::CANONICAL_OWNER,
                    'status' => (string) ($probe['status'] ?? 'healthy'),
                    'mode' => (string) ($probe['mode'] ?? $this->adapter->getMode()),
                    'degraded_fallback_used' => (bool) ($probe['degraded_fallback_used'] ?? false),
                    'circuit_breaker' => $probe['circuit_breaker'] ?? [],
                    'error_envelope' => $probe['error_envelope'] ?? null,
                    'correlation_id' => $correlationId,
                ], 200)
                ->header('X-Correlation-ID', $correlationId);
        } catch (DomainException $exception) {
            return $this->domainErrorResponse($exception, $correlationId);
        }
    }

    /**
     * Flat canonical error response matching the OpenAPI ErrorResponse schema.
     */
    private function domainErrorResponse(DomainException $exception, string $correlationId): JsonResponse
    {
        $status = $exception->getHttpStatus();
        if ($status < 400 || $status > 599) {
            $status = 422;
        }

        return response()
            ->json([
                'schema_version' => self::SCHEMA_VERSION,
                'feature_id' => self::FEATURE_ID,
                'canonical_owner' => self::CANONICAL_OWNER,
                'code' => $exception->getErrorCode(),
                'error' => $exception->getErrorCode(),
                'message' => $exception->getMessage(),
                'retryable' => $exception->isRetryable(),
                'details' => $exception->getDetails(),
                'error_envelope' => $exception->toErrorEnvelope($correlationId),
                'correlation_id' => $correlationId,
            ], $status)
            ->header('X-Correlation-ID', $correlationId);
    }

    /**
     * @return array{
     *     tenant_id: string,
     *     actor_id: string,
     *     actor_roles: list<string>,
     *     correlation_id: string,
     *     zed_token: ?string
     * }
     * @throws DomainException
     */
    private function extractActorContext(Request $request): array
    {
        $rawCorrelation = $request->header('X-Correlation-ID');
        $correlationId = $rawCorrelation !== null && trim($rawCorrelation) !== ''
            ? $this->sanitizeHeaderValue('X-Correlation-ID', $rawCorrelation, 128)
            : $this->generateCorrelationId();

        $rawTenant = $request->header('X-Tenant-ID');
        $tenantId = $rawTenant !== null
            ? $this->sanitizeHeaderValue('X-Tenant-ID', $rawTenant, 128)
            : '';

        $rawActorId = $request->header('X-Actor-ID');
        $actorId = $rawActorId !== null && trim($rawActorId) !== ''
            ? $this->sanitizeHeaderValue('X-Actor-ID', $rawActorId, 128)
            : 'anonymous';

        $roles = [];
        foreach (['X-Actor-Role', 'X-Actor-Roles'] as $roleHeader) {
            $rawRoles = $request->header($roleHeader);
            if ($rawRoles === null) {
                continue;
            }

            $sanitized = $this->sanitizeHeaderValue($roleHeader, $rawRoles, self::MAX_HEADER_LENGTH);
            foreach (explode(',', $sanitized) as $role) {
                $normalized = strtolower(trim($role));
                if ($normalized !== '') {
                    $roles[] = $normalized;
                }
            }
        }
        $roles = array_values(array_unique($roles));

        $rawZedToken = $request->header('X-Zed-Token');
        $zedToken = $rawZedToken !== null && trim($rawZedToken) !== ''
            ? $this->sanitizeHeaderValue('X-Zed-Token', $rawZedToken, self::MAX_HEADER_LENGTH)
            : null;

        return [
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'actor_roles' => $roles,
            'correlation_id' => $correlationId,
            'zed_token' => $zedToken,
        ];
    }

    /**
     * @throws DomainException
     */
    private function sanitizeHeaderValue(string $headerName, string $value, int $maxLength): string
    {
        if (strlen($value) > $maxLength) {
            throw new DomainException(
                sprintf('Header "%s" exceeds maximum length of %d bytes.', $headerName, $maxLength),
                'INVALID_HEADER',
                422,
                [
                    'header' => $headerName,
                    'max_length' => $maxLength,
                ]
            );
        }

        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            throw new DomainException(
                sprintf('Header "%s" contains invalid control characters.', $headerName),
                'INVALID_HEADER',
                422,
                ['header' => $headerName]
            );
        }

        return trim($value);
    }

    /**
     * @param array<string, mixed> $payload
     * @throws DomainException
     */
    private function extractIdempotencyKey(Request $request, array $payload): string
    {
        $rawHeader = $request->header('Idempotency-Key') ?? $request->header('X-Idempotency-Key');
        if (is_string($rawHeader) && trim($rawHeader) !== '') {
            return $this->sanitizeHeaderValue('Idempotency-Key', $rawHeader, 128);
        }

        $bodyKey = $payload['idempotency_key'] ?? null;
        if (is_string($bodyKey) && trim($bodyKey) !== '') {
            return $this->sanitizeHeaderValue('idempotency_key', $bodyKey, 128);
        }

        throw new DomainException(
            'Missing required Idempotency-Key header or idempotency_key field.',
            'MISSING_IDEMPOTENCY_KEY',
            422,
            ['header' => 'Idempotency-Key']
        );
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
            || preg_match('/^[A-Za-z0-9_.:-]+$/', $executionId) !== 1
        ) {
            throw new DomainException(
                'Invalid executionId format.',
                'INVALID_EXECUTION_ID',
                422,
                ['execution_id' => $executionId]
            );
        }
    }

    /**
     * @throws DomainException
     */
    private function extractSinceClock(Request $request): ?int
    {
        $raw = $request->query('since_clock');
        if ($raw === null || $raw === '') {
            return null;
        }

        if (!is_string($raw) || !ctype_digit($raw)) {
            throw new DomainException(
                'since_clock must be a non-negative integer.',
                'INVALID_SINCE_CLOCK',
                422,
                ['query' => 'since_clock']
            );
        }

        return (int) $raw;
    }

    /**
     * @param array<string, mixed> $decoded
     * @return array<string, mixed>
     */
    private function buildDeltaCatchUp(array $decoded, int $sinceClock, int $currentClock): array
    {
        $rawDeltas = [];
        if (isset($decoded['delta_log']) && is_array($decoded['delta_log'])) {
            $rawDeltas = $decoded['delta_log'];
        } elseif (isset($decoded['deltas']) && is_array($decoded['deltas'])) {
            $rawDeltas = $decoded['deltas'];
        } elseif (isset($decoded['events']) && is_array($decoded['events'])) {
            $rawDeltas = $decoded['events'];
        }

        $filtered = [];
        $earliestClock = null;

        foreach ($rawDeltas as $delta) {
            if (!is_array($delta)) {
                continue;
            }

            $clock = (int) ($delta['lamport'] ?? $delta['lamport_clock'] ?? $delta['clock'] ?? 0);
            if ($earliestClock === null || $clock < $earliestClock) {
                $earliestClock = $clock;
            }

            if ($clock > $sinceClock) {
                $filtered[] = $delta;
            }
        }

        $compaction = is_array($decoded['compaction'] ?? null) ? $decoded['compaction'] : [];
        $compactedCount = (int) ($compaction['compacted_count'] ?? $decoded['compacted_delta_count'] ?? 0);
        $compactedUpTo = (int) ($compaction['compacted_up_to_lamport'] ?? 0);
        $fullResyncRequired = $compactedCount > 0
            && ($earliestClock === null || $sinceClock < max($compactedUpTo, $earliestClock - 1));

        return [
            'since_clock' => $sinceClock,
            'current_clock' => $currentClock,
            'delta_count' => count($filtered),
            'full_resync_required' => $fullResyncRequired,
            'deltas' => $filtered,
        ];
    }

    /**
     * @param array<string, mixed> $decoded
     * @return array<string, mixed>
     */
    private function formatStateEnvelope(
        RecurringDunningState $state,
        array $decoded,
        string $correlationId,
        bool $idempotentReplay
    ): array {
        return [
            'schema_version' => $state->schema_version,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'execution_id' => $state->execution_id,
            'tenant_id' => $state->tenant_id,
            'idempotency_key' => $state->idempotency_key,
            'status' => $state->status,
            'lamport_clock' => $state->lamport_clock,
            'version' => $state->version,
            'previous_checksum' => $state->previous_checksum,
            'audit_checksum' => $state->audit_checksum,
            'correlation_id' => $correlationId,
            'zed_token' => $state->zed_token,
            'degraded_fallback_used' => $state->degraded_fallback_used,
            'replayed' => $idempotentReplay,
            'idempotent_replay' => $idempotentReplay,
            'error_envelope' => $decoded['error_envelope'] ?? null,
            'provider_unavailable' => $state->degraded_fallback_used ? ($decoded['error_envelope'] ?? null) : null,
            'data' => $decoded,
        ];
    }

    private function stateJsonResponse(
        RecurringDunningState $state,
        string $correlationId,
        int $statusCode,
        bool $idempotentReplay
    ): JsonResponse {
        $body = $this->formatStateEnvelope($state, $state->getDecodedPayload(), $correlationId, $idempotentReplay);

        return response()
            ->json($body, $statusCode)
            ->header('X-Correlation-ID', $correlationId);
    }

    /**
     * @param array<string, mixed> $payload
     * @throws DomainException
     */
    private function computeRequestFingerprint(string $tenantId, array $payload): string
    {
        $canonical = $this->sortKeysRecursively($payload);

        return hash('sha256', $tenantId . '|' . $this->encodeJson($canonical));
    }

    /**
     * @param array<mixed> $data
     * @return array<mixed>
     */
    private function sortKeysRecursively(array $data): array
    {
        if (!array_is_list($data)) {
            ksort($data);
        }

        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = $this->sortKeysRecursively($value);
            }
        }

        return $data;
    }

    /**
     * @param array<mixed> $data
     * @throws DomainException
     */
    private function encodeJson(array $data): string
    {
        try {
            return json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $exception) {
            throw new DomainException(
                'Failed to serialize payload to JSON.',
                'JSON_SERIALIZATION_ERROR',
                422,
                ['reason' => $exception->getMessage()],
                false,
                $exception
            );
        }
    }

    private function resolveFallbackCorrelationId(Request $request): string
    {
        $raw = $request->header('X-Correlation-ID');
        if (is_string($raw) && $raw !== '' && strlen($raw) <= 128 && preg_match('/[\x00-\x1F\x7F]/', $raw) !== 1) {
            return trim($raw);
        }

        return $this->generateCorrelationId();
    }

    private function generateCorrelationId(): string
    {
        return 'r20f03-' . bin2hex(random_bytes(8));
    }
}
