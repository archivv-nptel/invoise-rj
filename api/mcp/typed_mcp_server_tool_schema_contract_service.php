<?php

declare(strict_types=1);

namespace Api\Mcp;

use App\Repositories\McpToolInvocationF12Repository;

final class TypedMcpServerToolSchemaContractService
{
    public const POLICY_PROXY_SLA_MS = 8.0;
    public const DEGRADED_FALLBACK_SLA_MS = 500.0;

    private ToolSchemaValidator $validator;

    private CapabilityTokenVerifier $tokenVerifier;

    private HitlApprovalStateMachine $stateMachine;

    private TypedMcpServerToolSchemaContractSchema $schema;

    private TypedMcpServerToolSchemaContractAdapter $adapter;

    private ?McpToolInvocationF12Repository $repository;

    /** @var array<string, array<string, mixed>> */
    private array $memoryRecords = [];

    /** @var array<string, string> */
    private array $memoryIdempotencyIndex = [];

    /** @var array<string, string> */
    private array $memoryLatestChecksum = [];

    public function __construct(
        ?ToolSchemaValidator $validator = null,
        ?CapabilityTokenVerifier $tokenVerifier = null,
        ?HitlApprovalStateMachine $stateMachine = null,
        ?TypedMcpServerToolSchemaContractSchema $schema = null,
        ?TypedMcpServerToolSchemaContractAdapter $adapter = null,
        ?McpToolInvocationF12Repository $repository = null
    ) {
        $this->validator = $validator ?? new ToolSchemaValidator();
        $this->tokenVerifier = $tokenVerifier ?? new CapabilityTokenVerifier();
        $this->stateMachine = $stateMachine ?? new HitlApprovalStateMachine();
        $this->schema = $schema ?? new TypedMcpServerToolSchemaContractSchema();
        $this->adapter = $adapter ?? new TypedMcpServerToolSchemaContractAdapter();
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => 'ok',
            'feature' => TypedMcpServerToolSchemaContractSchema::FEATURE_CODE,
            'contract' => TypedMcpServerToolSchemaContractSchema::CONTRACT_ID,
            'contract_version' => TypedMcpServerToolSchemaContractSchema::CONTRACT_NAME,
            'cloudevent_type' => TypedMcpServerToolSchemaContractSchema::CLOUDEVENT_TYPE,
            'cloudevent_source' => TypedMcpServerToolSchemaContractSchema::CLOUDEVENT_SOURCE,
            'sla' => [
                'policy_proxy_overhead_ms' => self::POLICY_PROXY_SLA_MS,
                'degraded_fallback_ms' => self::DEGRADED_FALLBACK_SLA_MS,
            ],
            'registered_tools' => $this->validator->listToolNames(),
            'adapter' => $this->adapter->status(),
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $rawPayload
     * @return array{http_status: int, replayed: bool, data: array<string, mixed>}
     */
    public function invokeTool(
        string $rawTenantId,
        array $scopes,
        string $rawIdempotencyKey,
        array $rawPayload
    ): array {
        $proxyStartNs = hrtime(true);

        $tenantId = $this->tokenVerifier->assertValidTenantId($rawTenantId);
        $this->tokenVerifier->assertHasScope($scopes, CapabilityTokenVerifier::SCOPE_EXECUTE);

        $idempotencyKey = $this->assertValidIdempotencyKey($rawIdempotencyKey);
        $validatedRequest = $this->schema->validateInvokeRequest($rawPayload);

        $toolName = $validatedRequest['tool_name'];
        $arguments = $validatedRequest['arguments'];

        $requestFingerprint = hash('sha256', ChecksumChain::canonicalize([
            'tool_name' => $toolName,
            'arguments' => $arguments,
            'simulate_degraded' => $validatedRequest['simulate_degraded'],
        ]));

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
            $existingFingerprint = is_string($existingPayload['request_fingerprint'] ?? null)
                ? $existingPayload['request_fingerprint']
                : '';

            if ($existingFingerprint !== $requestFingerprint) {
                throw DomainException::conflict(
                    'IDEMPOTENCY_KEY_CONFLICT',
                    'Idempotency-Key was already used with a different tool invocation payload.',
                    ['idempotency_key' => $idempotencyKey]
                );
            }

            return [
                'http_status' => 200,
                'replayed' => true,
                'data' => $this->formatResponseRecord($existing, true),
            ];
        }

        $capabilityClaims = null;
        if ($validatedRequest['capability_token'] !== null) {
            $capabilityClaims = $this->tokenVerifier->verifyToken(
                $validatedRequest['capability_token'],
                $tenantId,
                $toolName,
                [CapabilityTokenVerifier::SCOPE_EXECUTE]
            );
        }

        $schemaResult = $this->validator->validate($toolName, $arguments, $validatedRequest['tool_schema']);
        $policyProxyOverheadMs = round((hrtime(true) - $proxyStartNs) / 1_000_000, 3);

        $invocationId = 'mcp_' . bin2hex(random_bytes(12));
        $requiresHitl = $schemaResult['requires_hitl'];
        $degraded = false;
        $degradedFallbackMs = null;
        $executionResult = null;

        if ($requiresHitl && !$validatedRequest['simulate_degraded']) {
            $status = $this->stateMachine->initialStatus(true, false);
        } else {
            try {
                $executionResult = $this->adapter->executeTool(
                    $toolName,
                    $schemaResult['validated_arguments'],
                    $tenantId,
                    $validatedRequest['simulate_degraded']
                );
                $status = $this->stateMachine->initialStatus(false, false);
            } catch (DomainException $e) {
                if ($e->errorCode() !== 'UPSTREAM_MCP_DEGRADED') {
                    throw $e;
                }
                $fallbackStartNs = hrtime(true);
                $degraded = true;
                $status = $this->stateMachine->initialStatus($requiresHitl, true);
                $executionResult = $this->buildDeterministicDegradedFallback($toolName, $schemaResult['validated_arguments'], $tenantId);
                $degradedFallbackMs = round((hrtime(true) - $fallbackStartNs) / 1_000_000, 3);
            }
        }

        $previousChecksum = $this->latestAuditChecksum($tenantId);
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        $payloadToStore = [
            'invocation_id' => $invocationId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'contract_id' => TypedMcpServerToolSchemaContractSchema::CONTRACT_ID,
            'contract_version' => TypedMcpServerToolSchemaContractSchema::CONTRACT_NAME,
            'tool_name' => $toolName,
            'schema_version' => $schemaResult['schema_version'],
            'risk_level' => $schemaResult['risk_level'],
            'mutating' => $schemaResult['mutating'],
            'requires_hitl' => $requiresHitl,
            'arguments' => $schemaResult['validated_arguments'],
            'request_fingerprint' => $requestFingerprint,
            'correlation_id' => $validatedRequest['correlation_id'],
            'capability_verified' => $capabilityClaims !== null,
            'degraded' => $degraded,
            'policy_proxy_overhead_ms' => $policyProxyOverheadMs,
            'degraded_fallback_ms' => $degradedFallbackMs,
            'execution_result' => $executionResult,
            'approval' => null,
            'history' => [
                [
                    'status' => $status,
                    'timestamp' => $nowIso,
                    'actor' => 'mcp-policy-proxy',
                ],
            ],
            'previous_audit_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
        ];

        $auditChecksum = ChecksumChain::compute($payloadToStore, $previousChecksum);
        $cloudEvent = $this->schema->buildCloudEvent(
            $invocationId,
            $tenantId,
            $status,
            [
                'tool_name' => $toolName,
                'risk_level' => $schemaResult['risk_level'],
                'requires_hitl' => $requiresHitl,
                'degraded' => $degraded,
                'policy_proxy_overhead_ms' => $policyProxyOverheadMs,
            ],
            $auditChecksum,
            $nowIso
        );
        $payloadToStore['cloudevent'] = $cloudEvent;

        $saved = $this->persistCreate([
            'id' => $invocationId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'payload' => $payloadToStore,
            'audit_checksum' => $auditChecksum,
        ]);

        return [
            'http_status' => 201,
            'replayed' => false,
            'data' => $this->formatResponseRecord($saved, false),
        ];
    }

    /**
     * @param list<string> $scopes
     * @param array<string, mixed> $rawPayload
     * @return array{http_status: int, data: array<string, mixed>}
     */
    public function approveInvocation(
        string $rawTenantId,
        array $scopes,
        string $invocationId,
        array $rawPayload
    ): array {
        $tenantId = $this->tokenVerifier->assertValidTenantId($rawTenantId);
        $this->tokenVerifier->assertHasScope($scopes, CapabilityTokenVerifier::SCOPE_APPROVE);

        $approvalInput = $this->schema->validateApprovalRequest($rawPayload);
        $existing = $this->findById($invocationId);

        if ($existing === null) {
            throw DomainException::notFound(
                'INVOCATION_NOT_FOUND',
                sprintf('MCP tool invocation "%s" was not found.', $invocationId)
            );
        }

        if ($existing['tenant_id'] !== $tenantId) {
            throw DomainException::forbidden(
                'CROSS_TENANT_ACCESS_DENIED',
                'Cross-tenant access to MCP invocation is forbidden.'
            );
        }

        $currentStatus = is_string($existing['status'] ?? null) ? $existing['status'] : '';
        $nextStatus = $this->stateMachine->targetForDecision($currentStatus, $approvalInput['decision']);

        $payload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $history = is_array($payload['history'] ?? null) ? $payload['history'] : [];
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        $history[] = [
            'status' => $nextStatus,
            'timestamp' => $nowIso,
            'actor' => $approvalInput['approver_id'],
            'reason' => $approvalInput['reason'],
        ];

        $finalStatus = $nextStatus;
        $executionResult = $payload['execution_result'] ?? null;
        $degraded = (bool) ($payload['degraded'] ?? false);
        $degradedFallbackMs = $payload['degraded_fallback_ms'] ?? null;

        if ($nextStatus === HitlApprovalStateMachine::STATUS_APPROVED) {
            $toolName = is_string($payload['tool_name'] ?? null) ? $payload['tool_name'] : '';
            $arguments = is_array($payload['arguments'] ?? null) ? $payload['arguments'] : [];

            try {
                $executionResult = $this->adapter->executeTool($toolName, $arguments, $tenantId, false);
                $this->stateMachine->assertTransition(
                    HitlApprovalStateMachine::STATUS_APPROVED,
                    HitlApprovalStateMachine::STATUS_EXECUTED
                );
                $finalStatus = HitlApprovalStateMachine::STATUS_EXECUTED;
            } catch (DomainException $e) {
                if ($e->errorCode() !== 'UPSTREAM_MCP_DEGRADED') {
                    throw $e;
                }
                $fallbackStartNs = hrtime(true);
                $this->stateMachine->assertTransition(
                    HitlApprovalStateMachine::STATUS_APPROVED,
                    HitlApprovalStateMachine::STATUS_DEGRADED_FALLBACK
                );
                $finalStatus = HitlApprovalStateMachine::STATUS_DEGRADED_FALLBACK;
                $degraded = true;
                $executionResult = $this->buildDeterministicDegradedFallback($toolName, $arguments, $tenantId);
                $degradedFallbackMs = round((hrtime(true) - $fallbackStartNs) / 1_000_000, 3);
            }

            $history[] = [
                'status' => $finalStatus,
                'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
                'actor' => 'mcp-execution-engine',
            ];
        }

        $previousChecksum = is_string($existing['audit_checksum'] ?? null) ? $existing['audit_checksum'] : null;
        $payload['approval'] = [
            'decision' => $approvalInput['decision'],
            'approver_id' => $approvalInput['approver_id'],
            'reason' => $approvalInput['reason'],
            'decided_at' => $nowIso,
        ];
        $payload['execution_result'] = $executionResult;
        $payload['degraded'] = $degraded;
        $payload['degraded_fallback_ms'] = $degradedFallbackMs;
        $payload['history'] = $history;
        $payload['previous_audit_checksum'] = $previousChecksum ?? ChecksumChain::GENESIS_HASH;
        unset($payload['cloudevent']);

        $auditChecksum = ChecksumChain::compute($payload, $previousChecksum);
        $payload['cloudevent'] = $this->schema->buildCloudEvent(
            $invocationId,
            $tenantId,
            $finalStatus,
            [
                'tool_name' => $payload['tool_name'] ?? '',
                'decision' => $approvalInput['decision'],
                'approver_id' => $approvalInput['approver_id'],
                'degraded' => $degraded,
            ],
            $auditChecksum,
            $nowIso
        );

        $updated = $this->persistUpdate($invocationId, $finalStatus, $payload, $auditChecksum);

        return [
            'http_status' => 200,
            'data' => $this->formatResponseRecord($updated, false),
        ];
    }

    /**
     * @param list<string> $scopes
     * @return array{http_status: int, data: array<string, mixed>}
     */
    public function getById(string $rawTenantId, array $scopes, string $invocationId): array
    {
        $tenantId = $this->tokenVerifier->assertValidTenantId($rawTenantId);
        $this->tokenVerifier->assertHasScope($scopes, CapabilityTokenVerifier::SCOPE_READ);

        $record = $this->findById($invocationId);
        if ($record === null) {
            throw DomainException::notFound(
                'INVOCATION_NOT_FOUND',
                sprintf('MCP tool invocation "%s" was not found.', $invocationId)
            );
        }

        if ($record['tenant_id'] !== $tenantId) {
            throw DomainException::forbidden(
                'CROSS_TENANT_ACCESS_DENIED',
                'Cross-tenant access to MCP invocation is forbidden.'
            );
        }

        return [
            'http_status' => 200,
            'data' => $this->formatResponseRecord($record, false),
        ];
    }

    private function assertValidIdempotencyKey(string $key): string
    {
        $trimmed = trim($key);
        $this->adapter->assertNoCrlf($trimmed, 'Idempotency-Key');

        if ($trimmed === '' || strlen($trimmed) > 128) {
            throw DomainException::badRequest(
                'INVALID_IDEMPOTENCY_KEY',
                'Header Idempotency-Key is required and must be 1 to 128 characters.'
            );
        }

        return $trimmed;
    }

    /**
     * @param array<string, mixed> $arguments
     * @return array<string, mixed>
     */
    private function buildDeterministicDegradedFallback(
        string $toolName,
        array $arguments,
        string $tenantId
    ): array {
        $fallbackHash = substr(hash('sha256', 'fallback|' . $tenantId . '|' . $toolName . '|' . ChecksumChain::canonicalize($arguments)), 0, 16);

        return [
            'adapter_mode' => 'degraded_fallback',
            'degraded' => true,
            'tool_name' => $toolName,
            'tenant_id' => $tenantId,
            'fallback_ref' => 'fb_' . $fallbackHash,
            'reason' => 'Deterministic SES-2 degraded fallback executed within 500ms SLA.',
            'executed_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'output' => [
                'ok' => false,
                'queued_for_reconciliation' => true,
                'deterministic_digest' => $fallbackHash,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function formatResponseRecord(array $record, bool $replayed): array
    {
        $payload = is_array($record['payload'] ?? null) ? $record['payload'] : [];

        return [
            'id' => $record['id'],
            'tenant_id' => $record['tenant_id'],
            'idempotency_key' => $record['idempotency_key'],
            'status' => $record['status'],
            'replayed' => $replayed,
            'contract' => TypedMcpServerToolSchemaContractSchema::CONTRACT_ID,
            'contract_version' => TypedMcpServerToolSchemaContractSchema::CONTRACT_NAME,
            'tool_name' => $payload['tool_name'] ?? null,
            'risk_level' => $payload['risk_level'] ?? null,
            'requires_hitl' => $payload['requires_hitl'] ?? false,
            'degraded' => $payload['degraded'] ?? false,
            'policy_proxy_overhead_ms' => $payload['policy_proxy_overhead_ms'] ?? 0.0,
            'degraded_fallback_ms' => $payload['degraded_fallback_ms'] ?? null,
            'execution_result' => $payload['execution_result'] ?? null,
            'approval' => $payload['approval'] ?? null,
            'history' => $payload['history'] ?? [],
            'audit_checksum' => $record['audit_checksum'],
            'cloudevent' => $payload['cloudevent'] ?? null,
        ];
    }

    /**
     * @return ?array<string, mixed>
     */
    private function findById(string $id): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findById($id);
        }

        return $this->memoryRecords[$id] ?? null;
    }

    /**
     * @return ?array<string, mixed>
     */
    private function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        }

        $composite = $tenantId . '|' . $idempotencyKey;
        $id = $this->memoryIdempotencyIndex[$composite] ?? null;

        return $id !== null ? ($this->memoryRecords[$id] ?? null) : null;
    }

    private function latestAuditChecksum(string $tenantId): ?string
    {
        if ($this->repository !== null) {
            return $this->repository->latestAuditChecksum($tenantId);
        }

        return $this->memoryLatestChecksum[$tenantId] ?? null;
    }

    /**
     * @param array{
     *     id: string,
     *     tenant_id: string,
     *     idempotency_key: string,
     *     status: string,
     *     payload: array<string, mixed>,
     *     audit_checksum: string
     * } $record
     * @return array<string, mixed>
     */
    private function persistCreate(array $record): array
    {
        if ($this->repository !== null) {
            return $this->repository->create($record);
        }

        $this->memoryRecords[$record['id']] = $record;
        $this->memoryIdempotencyIndex[$record['tenant_id'] . '|' . $record['idempotency_key']] = $record['id'];
        $this->memoryLatestChecksum[$record['tenant_id']] = $record['audit_checksum'];

        return $record;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function persistUpdate(string $id, string $status, array $payload, string $auditChecksum): array
    {
        if ($this->repository !== null) {
            return $this->repository->updateState($id, $status, $payload, $auditChecksum);
        }

        $record = $this->memoryRecords[$id];
        $record['status'] = $status;
        $record['payload'] = $payload;
        $record['audit_checksum'] = $auditChecksum;
        $this->memoryRecords[$id] = $record;
        $this->memoryLatestChecksum[(string) $record['tenant_id']] = $auditChecksum;

        return $record;
    }
}
