<?php

declare(strict_types=1);

namespace App\Production\Batch3\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Repositories\F12McpGatewayRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F12: Typed MCP Server & Tool-Schema Contract (OWN-20) — Production Execution Kernel.
 *
 * Implements:
 *  - OWN-20 (`contracts.mcp.gateway.v1`) strict JSON-Schema parameter validator
 *    (string|integer|number|boolean|array, required, additionalProperties=false, min/max bounds)
 *  - R22 capability token verification via hash_equals against HMAC-SHA256(tenant|tool|risk_level)
 *  - Human-in-the-Loop (HITL) approval state machine for read_only, mutating, and destructive tools
 *  - [SES-2] fail-closed degraded-mode guard (allows read_only fallback; blocks mutating/destructive with 503)
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409), & immutable quota ledger
 *  - CloudEvents 1.0 envelope and deterministic SSE progress stream
 */
final class F12McpGatewayService
{
    public const EVENT_TYPE = 'com.meridian.r20.typed_mcp_server_tool_schema_contract.v1';
    public const SOURCE = '/api/v2/invoise_rj/typed-mcp-server-tool-schema-contract';
    public const CONTRACT_ID = 'contracts.mcp.gateway.v1';

    /** @var array<int, string> */
    private const ALLOWED_RISK_LEVELS = ['read_only', 'mutating', 'destructive'];

    /** @var array<int, string> */
    private const ALLOWED_SCHEMA_TYPES = ['string', 'integer', 'number', 'boolean', 'array'];

    /** @var array<string, array<int, string>> */
    private const LEGAL_HITL_TRANSITIONS = [
        'pending_approval' => ['approved', 'rejected'],
        'approved' => ['executed', 'rejected'],
        'executed' => [],
        'rejected' => [],
    ];

    public function __construct(
        private readonly F12McpGatewayRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                [
                    'replayed' => true,
                    'status' => $existing['status'],
                    'contract' => self::CONTRACT_ID,
                ],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validateInvocationPayload($payload, $principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $this->verifyCapabilityToken(
            tenantId: $principal->tenantId,
            toolName: (string) $validated['tool_name'],
            riskLevel: (string) $validated['risk_level'],
            providedToken: (string) $validated['capability_token'],
            secret: $secret,
        );

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $riskLevel = (string) $validated['risk_level'];

        if ($degraded && $riskLevel !== 'read_only') {
            throw new ProdFeatureException(
                503,
                'DEGRADED_MUTATION_BLOCKED',
                sprintf('MCP %s tool "%s" is blocked while tenant is in degraded mode.', $riskLevel, (string) $validated['tool_name']),
                retryable: true,
                degradedFallbackUsed: true,
                details: [
                    'contract' => self::CONTRACT_ID,
                    'tool_name' => $validated['tool_name'],
                    'risk_level' => $riskLevel,
                ],
            );
        }

        $hitl = $this->resolveInitialHitlState($validated);
        $computed = $this->buildExecutionResult($validated, $hitl, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'contract' => self::CONTRACT_ID,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f12_' . bin2hex(random_bytes(10));
        $quotaUnits = match ($riskLevel) {
            'read_only' => 1,
            'mutating' => 2,
            default => 3,
        };

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $hitl['status'],
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: $quotaUnits,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'contract' => self::CONTRACT_ID,
                'tool_name' => $validated['tool_name'],
                'risk_level' => $riskLevel,
                'status' => $record['status'],
                'approval_state' => $hitl['approval_state'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'MCP tool invocation record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * Updates an MCP tool invocation with optimistic locking and strict HITL state machine validation.
     *
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        // Fail closed on missing or soft-deleted records (blocks resurrection)
        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'MCP tool invocation record not found or already deleted.', retryable: false);
        }

        if ((int) $existing['version'] !== $expectedVersion) {
            throw new ProdFeatureException(
                409,
                'VERSION_CONFLICT',
                sprintf('Optimistic lock conflict: expected version %d, current version is %d.', $expectedVersion, (int) $existing['version']),
                retryable: false,
            );
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];

        // Allow lightweight HITL transition payloads by inheriting unchanged tool metadata from persisted state
        $mergedPayload = [
            'tool_name' => $payload['tool_name'] ?? ($existingPayload['tool_name'] ?? ''),
            'risk_level' => $payload['risk_level'] ?? ($existingPayload['risk_level'] ?? ''),
            'tool_schema' => $payload['tool_schema'] ?? ($existingPayload['tool_schema'] ?? null),
            'arguments' => $payload['arguments'] ?? ($existingPayload['arguments'] ?? null),
            'capability_token' => $payload['capability_token'] ?? ($existingPayload['capability_token'] ?? ''),
            'approval_state' => $payload['approval_state'] ?? ($payload['status'] ?? ''),
            'approver_id' => $payload['approver_id'] ?? ($existingPayload['approver_id'] ?? null),
            'rejection_reason' => $payload['rejection_reason'] ?? null,
        ];

        $validated = $this->validateInvocationPayload($mergedPayload, $principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $this->verifyCapabilityToken(
            tenantId: $principal->tenantId,
            toolName: (string) $validated['tool_name'],
            riskLevel: (string) $validated['risk_level'],
            providedToken: (string) $validated['capability_token'],
            secret: $secret,
        );

        $currentStatus = (string) $existing['status'];
        $targetState = is_string($mergedPayload['approval_state']) ? trim($mergedPayload['approval_state']) : '';
        if ($targetState === '') {
            throw new ProdFeatureException(
                400,
                'MISSING_APPROVAL_STATE',
                'approval_state (or status) transition target is required on update.',
                retryable: false,
            );
        }

        $allowedTargets = self::LEGAL_HITL_TRANSITIONS[$currentStatus] ?? [];
        if (! in_array($targetState, $allowedTargets, true)) {
            throw new ProdFeatureException(
                409,
                'ILLEGAL_STATE_TRANSITION',
                sprintf('Illegal HITL approval transition from "%s" to "%s".', $currentStatus, $targetState),
                retryable: false,
                details: [
                    'current_state' => $currentStatus,
                    'requested_state' => $targetState,
                    'allowed_transitions' => $allowedTargets,
                ],
            );
        }

        $approverId = is_string($validated['approver_id']) && $validated['approver_id'] !== ''
            ? $validated['approver_id']
            : null;
        if ($targetState === 'approved' && $approverId === null) {
            throw new ProdFeatureException(
                400,
                'MISSING_APPROVER_ID',
                'approver_id is required when transitioning to approved.',
                retryable: false,
            );
        }
        if ($targetState === 'rejected' && $approverId === null) {
            $approverId = $principal->actorId;
            $validated['approver_id'] = $approverId;
        }

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $riskLevel = (string) $validated['risk_level'];
        if ($degraded && $riskLevel !== 'read_only' && in_array($targetState, ['approved', 'executed'], true)) {
            throw new ProdFeatureException(
                503,
                'DEGRADED_MUTATION_BLOCKED',
                sprintf('MCP %s tool "%s" cannot advance to "%s" while tenant is in degraded mode.', $riskLevel, (string) $validated['tool_name'], $targetState),
                retryable: true,
                degradedFallbackUsed: true,
            );
        }

        $hitl = [
            'status' => $targetState,
            'approval_state' => $targetState,
            'approver_id' => $approverId,
            'previous_status' => $currentStatus,
            'transitioned_at' => gmdate('c'),
        ];
        $validated['approval_state'] = $targetState;

        $computed = $this->buildExecutionResult($validated, $hitl, $degraded);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'contract' => self::CONTRACT_ID,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $targetState,
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'contract' => self::CONTRACT_ID,
                'tool_name' => $validated['tool_name'],
                'risk_level' => $riskLevel,
                'status' => $updated['status'],
                'previous_status' => $currentStatus,
                'version' => $updated['version'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        if (! $this->repository->softDelete($principal->tenantId, $id)) {
            throw new ProdFeatureException(404, 'NOT_FOUND', 'MCP tool invocation record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_units_preserved' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Builds deterministic SSE progress frames for MCP gateway execution audit streaming.
     */
    public function buildSseProgressStream(AuthenticatedPrincipal $principal, string $id): string
    {
        $record = $this->get($principal, $id);
        $frames = [
            ['stage' => 'r22_capability_verified', 'progress' => 25, 'id' => $record['id']],
            ['stage' => 'own20_schema_validated', 'progress' => 50, 'id' => $record['id']],
            ['stage' => 'hitl_policy_evaluated', 'progress' => 75, 'id' => $record['id'], 'status' => $record['status']],
            [
                'stage' => 'completed',
                'progress' => 100,
                'id' => $record['id'],
                'status' => $record['status'],
                'audit_checksum' => $record['audit_checksum'],
            ],
        ];

        $out = '';
        foreach ($frames as $idx => $frame) {
            $out .= 'id: ' . ($idx + 1) . "\n";
            $out .= "event: mcp_gateway_progress\n";
            $out .= 'data: ' . json_encode($frame, JSON_THROW_ON_ERROR) . "\n\n";
        }

        return $out;
    }

    /**
     * Validates tool_name, risk_level, capability_token presence, OWN-20 tool_schema, and arguments.
     *
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    private function validateInvocationPayload(array $payload, string $tenantId): array
    {
        $toolName = isset($payload['tool_name']) && is_string($payload['tool_name']) ? trim($payload['tool_name']) : '';
        if ($toolName === '' || strlen($toolName) > 128 || ! preg_match('/^[a-zA-Z0-9._:-]+$/', $toolName)) {
            throw new ProdFeatureException(
                400,
                'INVALID_TOOL_NAME',
                'tool_name is required (1..128 chars, alphanumeric/._:-).',
                retryable: false,
            );
        }

        $riskLevel = isset($payload['risk_level']) && is_string($payload['risk_level']) ? trim($payload['risk_level']) : '';
        if (! in_array($riskLevel, self::ALLOWED_RISK_LEVELS, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_RISK_LEVEL',
                'risk_level must be one of: read_only, mutating, destructive.',
                retryable: false,
            );
        }

        $capabilityToken = isset($payload['capability_token']) && is_string($payload['capability_token'])
            ? trim($payload['capability_token'])
            : '';
        if ($capabilityToken === '') {
            throw new ProdFeatureException(
                403,
                'INVALID_CAPABILITY_TOKEN',
                'R22 capability_token is required.',
                retryable: false,
            );
        }

        $rawSchema = $payload['tool_schema'] ?? null;
        if (! is_array($rawSchema)) {
            throw new ProdFeatureException(
                400,
                'INVALID_TOOL_SCHEMA',
                'tool_schema must be a valid JSON-Schema object.',
                retryable: false,
            );
        }

        $normalizedSchema = $this->validateToolSchemaDefinition($rawSchema);

        $rawArguments = $payload['arguments'] ?? null;
        if (! is_array($rawArguments)) {
            throw new ProdFeatureException(
                422,
                'SCHEMA_VALIDATION_FAILED',
                'arguments must be an object matching tool_schema.',
                retryable: false,
                details: ['contract' => self::CONTRACT_ID],
            );
        }

        $this->validateArgumentsAgainstSchema($rawArguments, $normalizedSchema);

        $approvalState = isset($payload['approval_state']) && is_string($payload['approval_state'])
            ? trim($payload['approval_state'])
            : '';
        $approverId = isset($payload['approver_id']) && is_string($payload['approver_id'])
            ? trim($payload['approver_id'])
            : null;
        if ($approverId === '') {
            $approverId = null;
        }
        $rejectionReason = isset($payload['rejection_reason']) && is_string($payload['rejection_reason'])
            ? trim($payload['rejection_reason'])
            : null;

        return [
            'tenant_id' => $tenantId,
            'contract' => self::CONTRACT_ID,
            'tool_name' => $toolName,
            'risk_level' => $riskLevel,
            'capability_token' => $capabilityToken,
            'tool_schema' => $normalizedSchema,
            'arguments' => $rawArguments,
            'approval_state' => $approvalState,
            'approver_id' => $approverId,
            'rejection_reason' => $rejectionReason,
        ];
    }

    /**
     * Validates and normalizes the OWN-20 tool_schema contract.
     *
     * @param  array<string, mixed>  $schema
     * @return array{properties: array<string, array<string, mixed>>, required: array<int, string>, additionalProperties: bool}
     */
    private function validateToolSchemaDefinition(array $schema): array
    {
        $rawProperties = $schema['properties'] ?? null;
        if (! is_array($rawProperties)) {
            throw new ProdFeatureException(
                400,
                'INVALID_TOOL_SCHEMA',
                'tool_schema.properties must be an object mapping argument names to typed definitions.',
                retryable: false,
            );
        }

        /** @var array<string, array<string, mixed>> $properties */
        $properties = [];
        foreach ($rawProperties as $propName => $propDef) {
            if (! is_string($propName) || trim($propName) === '' || ! is_array($propDef)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TOOL_SCHEMA',
                    'Each tool_schema.properties entry must map a non-empty string key to a definition object.',
                    retryable: false,
                );
            }

            $type = isset($propDef['type']) && is_string($propDef['type']) ? trim($propDef['type']) : '';
            if (! in_array($type, self::ALLOWED_SCHEMA_TYPES, true)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TOOL_SCHEMA',
                    sprintf('Property "%s" has unsupported schema type "%s". Allowed: string, integer, number, boolean, array.', $propName, $type),
                    retryable: false,
                );
            }

            $properties[$propName] = $propDef;
        }

        $rawRequired = $schema['required'] ?? [];
        if (! is_array($rawRequired)) {
            throw new ProdFeatureException(
                400,
                'INVALID_TOOL_SCHEMA',
                'tool_schema.required must be a list of property names.',
                retryable: false,
            );
        }

        /** @var array<int, string> $required */
        $required = [];
        foreach ($rawRequired as $reqField) {
            if (! is_string($reqField) || trim($reqField) === '') {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TOOL_SCHEMA',
                    'tool_schema.required entries must be non-empty strings.',
                    retryable: false,
                );
            }
            $required[] = $reqField;
        }

        $additionalProperties = false;
        if (array_key_exists('additionalProperties', $schema)) {
            if (! is_bool($schema['additionalProperties'])) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TOOL_SCHEMA',
                    'tool_schema.additionalProperties must be a boolean.',
                    retryable: false,
                );
            }
            $additionalProperties = $schema['additionalProperties'];
        }

        return [
            'properties' => $properties,
            'required' => $required,
            'additionalProperties' => $additionalProperties,
        ];
    }

    /**
     * Strict JSON-Schema argument validation: required fields, types, additionalProperties=false, and min/max bounds.
     *
     * @param  array<mixed>  $arguments
     * @param  array{properties: array<string, array<string, mixed>>, required: array<int, string>, additionalProperties: bool}  $schema
     */
    private function validateArgumentsAgainstSchema(array $arguments, array $schema): void
    {
        /** @var array<int, string> $violations */
        $violations = [];
        $properties = $schema['properties'];

        // 1. Required fields check
        foreach ($schema['required'] as $reqKey) {
            if (! array_key_exists($reqKey, $arguments) || $arguments[$reqKey] === null) {
                $violations[] = sprintf('Missing required argument "%s".', $reqKey);
            }
        }

        // 2. additionalProperties=false check
        if (! $schema['additionalProperties']) {
            foreach (array_keys($arguments) as $argKey) {
                if (! is_string($argKey) || ! array_key_exists($argKey, $properties)) {
                    $violations[] = sprintf('Unknown additional property "%s" is not permitted.', (string) $argKey);
                }
            }
        }

        // 3. Strict type and min/max bounds checks
        foreach ($arguments as $argKey => $value) {
            if (! is_string($argKey) || ! array_key_exists($argKey, $properties)) {
                continue;
            }

            $def = $properties[$argKey];
            $expectedType = (string) $def['type'];

            $typeValid = match ($expectedType) {
                'string' => is_string($value),
                'integer' => is_int($value),
                'number' => is_int($value) || is_float($value),
                'boolean' => is_bool($value),
                'array' => is_array($value),
                default => false,
            };

            if (! $typeValid) {
                $violations[] = sprintf(
                    'Argument "%s" expected type "%s", got "%s".',
                    $argKey,
                    $expectedType,
                    get_debug_type($value),
                );
                continue;
            }

            if ($expectedType === 'integer' || $expectedType === 'number') {
                /** @var int|float $numVal */
                $numVal = $value;
                $min = $this->extractNumericBound($def, ['minimum', 'min']);
                $max = $this->extractNumericBound($def, ['maximum', 'max']);

                if ($min !== null && $numVal < $min) {
                    $violations[] = sprintf('Argument "%s" value %s is below minimum %s.', $argKey, (string) $numVal, (string) $min);
                }
                if ($max !== null && $numVal > $max) {
                    $violations[] = sprintf('Argument "%s" value %s exceeds maximum %s.', $argKey, (string) $numVal, (string) $max);
                }
            } elseif ($expectedType === 'string') {
                /** @var string $strVal */
                $strVal = $value;
                $len = strlen($strVal);
                $minLen = $this->extractNumericBound($def, ['minLength', 'min']);
                $maxLen = $this->extractNumericBound($def, ['maxLength', 'max']);

                if ($minLen !== null && $len < (int) $minLen) {
                    $violations[] = sprintf('Argument "%s" length %d is below minLength %d.', $argKey, $len, (int) $minLen);
                }
                if ($maxLen !== null && $len > (int) $maxLen) {
                    $violations[] = sprintf('Argument "%s" length %d exceeds maxLength %d.', $argKey, $len, (int) $maxLen);
                }
            } elseif ($expectedType === 'array') {
                /** @var array<mixed> $arrVal */
                $arrVal = $value;
                $count = count($arrVal);
                $minItems = $this->extractNumericBound($def, ['minItems', 'min']);
                $maxItems = $this->extractNumericBound($def, ['maxItems', 'max']);

                if ($minItems !== null && $count < (int) $minItems) {
                    $violations[] = sprintf('Argument "%s" item count %d is below minItems %d.', $argKey, $count, (int) $minItems);
                }
                if ($maxItems !== null && $count > (int) $maxItems) {
                    $violations[] = sprintf('Argument "%s" item count %d exceeds maxItems %d.', $argKey, $count, (int) $maxItems);
                }
            }
        }

        if ($violations !== []) {
            throw new ProdFeatureException(
                422,
                'SCHEMA_VALIDATION_FAILED',
                'MCP tool arguments failed OWN-20 strict schema validation.',
                retryable: false,
                details: [
                    'contract' => self::CONTRACT_ID,
                    'violations' => $violations,
                ],
            );
        }
    }

    /**
     * @param  array<string, mixed>  $def
     * @param  array<int, string>  $keys
     */
    private function extractNumericBound(array $def, array $keys): int|float|null
    {
        foreach ($keys as $key) {
            if (array_key_exists($key, $def) && (is_int($def[$key]) || is_float($def[$key]))) {
                return $def[$key];
            }
        }

        return null;
    }

    /**
     * Verifies R22 capability token via hash_equals against HMAC-SHA256(tenant_id|tool_name|risk_level).
     */
    private function verifyCapabilityToken(
        string $tenantId,
        string $toolName,
        string $riskLevel,
        string $providedToken,
        string $secret,
    ): void {
        $expected = InvoiseCrypto::hmacSha256(
            $tenantId . '|' . $toolName . '|' . $riskLevel,
            $secret,
        );

        if (! hash_equals($expected, $providedToken)) {
            throw new ProdFeatureException(
                403,
                'INVALID_CAPABILITY_TOKEN',
                'R22 capability token HMAC verification failed.',
                retryable: false,
                details: [
                    'contract' => self::CONTRACT_ID,
                    'tool_name' => $toolName,
                    'risk_level' => $riskLevel,
                ],
            );
        }
    }

    /**
     * Resolves initial HITL approval state for an MCP tool invocation.
     *
     * @param  array<string, mixed>  $validated
     * @return array{status: string, approval_state: string, approver_id: ?string}
     */
    private function resolveInitialHitlState(array $validated): array
    {
        $riskLevel = (string) $validated['risk_level'];
        if ($riskLevel === 'read_only') {
            return [
                'status' => 'executed',
                'approval_state' => 'auto_approved',
                'approver_id' => is_string($validated['approver_id']) ? $validated['approver_id'] : null,
            ];
        }

        $requestedApproval = (string) $validated['approval_state'];
        $approverId = is_string($validated['approver_id']) ? $validated['approver_id'] : null;

        if ($requestedApproval === 'approved') {
            if ($approverId === null) {
                throw new ProdFeatureException(
                    400,
                    'MISSING_APPROVER_ID',
                    'Pre-approved mutating/destructive MCP tool invocations require a valid approver_id.',
                    retryable: false,
                );
            }

            return [
                'status' => 'executed',
                'approval_state' => 'approved',
                'approver_id' => $approverId,
            ];
        }

        return [
            'status' => 'pending_approval',
            'approval_state' => 'pending_approval',
            'approver_id' => $approverId,
        ];
    }

    /**
     * Builds the deterministic MCP gateway execution envelope.
     *
     * @param  array<string, mixed>  $validated
     * @param  array<string, mixed>  $hitl
     * @return array<string, mixed>
     */
    private function buildExecutionResult(array $validated, array $hitl, bool $degraded): array
    {
        $status = (string) $hitl['status'];
        $executed = $status === 'executed';

        $argumentsHash = InvoiseCrypto::sha256Hex(
            json_encode($validated['arguments'], JSON_THROW_ON_ERROR),
        );

        return [
            'contract' => self::CONTRACT_ID,
            'tool_name' => $validated['tool_name'],
            'risk_level' => $validated['risk_level'],
            'schema_validated' => true,
            'capability_verified' => true,
            'hitl' => [
                'status' => $status,
                'approval_state' => $hitl['approval_state'],
                'approver_id' => $hitl['approver_id'] ?? null,
                'previous_status' => $hitl['previous_status'] ?? null,
                'transitioned_at' => $hitl['transitioned_at'] ?? gmdate('c'),
            ],
            'execution' => [
                'executed' => $executed,
                'execution_mode' => $degraded ? 'degraded_read_only_fallback' : 'standard',
                'arguments_sha256' => $argumentsHash,
                'output' => $executed
                    ? [
                        'ok' => true,
                        'tool_name' => $validated['tool_name'],
                        'validated_arguments' => $validated['arguments'],
                    ]
                    : null,
            ],
            'degraded_fallback_used' => $degraded,
        ];
    }
}
