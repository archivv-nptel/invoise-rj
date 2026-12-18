<?php

declare(strict_types=1);

namespace Api\Mcp;

final class TypedMcpServerToolSchemaContractSchema
{
    public const CONTRACT_ID = 'OWN-20';
    public const CONTRACT_NAME = 'contracts.mcp.gateway.v1';
    public const FEATURE_CODE = 'R20-F12';
    public const CLOUDEVENT_SPECVERSION = '1.0';
    public const CLOUDEVENT_TYPE = 'com.meridian.r20.typed_mcp_server_tool_schema_contract.v1';
    public const CLOUDEVENT_SOURCE = '/invoise-rj/r20-f12';
    public const CLOUDEVENT_DATACONTENTTYPE = 'application/json';

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     tool_name: string,
     *     arguments: array<string, mixed>,
     *     capability_token: ?string,
     *     tool_schema: ?array<string, mixed>,
     *     simulate_degraded: bool,
     *     correlation_id: ?string
     * }
     */
    public function validateInvokeRequest(array $payload): array
    {
        $violations = [];

        $toolName = $payload['tool_name'] ?? null;
        if (!is_string($toolName) || trim($toolName) === '' || strlen($toolName) > 128) {
            $violations[] = 'tool_name must be a non-empty string (max 128 chars).';
        }

        $arguments = $payload['arguments'] ?? null;
        if (!is_array($arguments)) {
            $violations[] = 'arguments must be a JSON object.';
        }

        $capabilityToken = $payload['capability_token'] ?? null;
        if ($capabilityToken !== null && (!is_string($capabilityToken) || trim($capabilityToken) === '')) {
            $violations[] = 'capability_token must be a non-empty string when provided.';
        }

        $toolSchema = $payload['tool_schema'] ?? null;
        if ($toolSchema !== null && !is_array($toolSchema)) {
            $violations[] = 'tool_schema must be an object when provided.';
        }

        $simulateDegraded = $payload['simulate_degraded'] ?? false;
        if (!is_bool($simulateDegraded)) {
            $violations[] = 'simulate_degraded must be a boolean when provided.';
        }

        $correlationId = $payload['correlation_id'] ?? null;
        if ($correlationId !== null && (!is_string($correlationId) || strlen($correlationId) > 128)) {
            $violations[] = 'correlation_id must be a string (max 128 chars) when provided.';
        }

        if ($violations !== []) {
            throw DomainException::validation(
                'OWN20_CONTRACT_VIOLATION',
                'Request payload violates OWN-20 (contracts.mcp.gateway.v1) schema.',
                ['contract' => self::CONTRACT_ID, 'violations' => $violations]
            );
        }

        /** @var string $validToolName */
        $validToolName = $toolName;
        /** @var array<string, mixed> $validArguments */
        $validArguments = $arguments;
        /** @var ?string $validToken */
        $validToken = is_string($capabilityToken) ? trim($capabilityToken) : null;
        /** @var ?array<string, mixed> $validSchema */
        $validSchema = is_array($toolSchema) ? $toolSchema : null;
        /** @var bool $validDegraded */
        $validDegraded = $simulateDegraded;
        /** @var ?string $validCorrelationId */
        $validCorrelationId = is_string($correlationId) ? trim($correlationId) : null;

        return [
            'tool_name' => trim($validToolName),
            'arguments' => $validArguments,
            'capability_token' => $validToken,
            'tool_schema' => $validSchema,
            'simulate_degraded' => $validDegraded,
            'correlation_id' => $validCorrelationId,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{decision: string, approver_id: string, reason: ?string}
     */
    public function validateApprovalRequest(array $payload): array
    {
        $violations = [];

        $decision = $payload['decision'] ?? null;
        if (!is_string($decision) || !in_array(strtolower(trim($decision)), ['approve', 'reject'], true)) {
            $violations[] = 'decision must be "approve" or "reject".';
        }

        $approverId = $payload['approver_id'] ?? null;
        if (!is_string($approverId) || trim($approverId) === '' || strlen($approverId) > 128) {
            $violations[] = 'approver_id must be a non-empty string (max 128 chars).';
        }

        $reason = $payload['reason'] ?? null;
        if ($reason !== null && (!is_string($reason) || strlen($reason) > 512)) {
            $violations[] = 'reason must be a string (max 512 chars) when provided.';
        }

        if ($violations !== []) {
            throw DomainException::validation(
                'OWN20_APPROVAL_VIOLATION',
                'Approval payload violates OWN-20 (contracts.mcp.gateway.v1) schema.',
                ['contract' => self::CONTRACT_ID, 'violations' => $violations]
            );
        }

        /** @var string $validDecision */
        $validDecision = $decision;
        /** @var string $validApprover */
        $validApprover = $approverId;
        /** @var ?string $validReason */
        $validReason = is_string($reason) ? trim($reason) : null;

        return [
            'decision' => strtolower(trim($validDecision)),
            'approver_id' => trim($validApprover),
            'reason' => $validReason,
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $invocationId,
        string $tenantId,
        string $status,
        array $data,
        string $auditChecksum,
        ?string $occurredAt = null
    ): array {
        return [
            'specversion' => self::CLOUDEVENT_SPECVERSION,
            'id' => 'evt_' . substr(hash('sha256', $invocationId . '|' . $status . '|' . $auditChecksum), 0, 24),
            'source' => self::CLOUDEVENT_SOURCE,
            'type' => self::CLOUDEVENT_TYPE,
            'datacontenttype' => self::CLOUDEVENT_DATACONTENTTYPE,
            'subject' => sprintf('tenant/%s/invocation/%s', $tenantId, $invocationId),
            'time' => $occurredAt ?? gmdate('Y-m-d\TH:i:s\Z'),
            'tenantid' => $tenantId,
            'contractid' => self::CONTRACT_ID,
            'contractversion' => self::CONTRACT_NAME,
            'auditchecksum' => $auditChecksum,
            'data' => array_merge($data, [
                'invocation_id' => $invocationId,
                'tenant_id' => $tenantId,
                'status' => $status,
                'contract_id' => self::CONTRACT_ID,
            ]),
        ];
    }

    /**
     * @param array<string, mixed> $event
     */
    public function validateCloudEvent(array $event): bool
    {
        $requiredStrings = [
            'specversion',
            'id',
            'source',
            'type',
            'datacontenttype',
            'subject',
            'time',
            'tenantid',
            'contractid',
            'auditchecksum',
        ];

        foreach ($requiredStrings as $key) {
            if (!isset($event[$key]) || !is_string($event[$key]) || $event[$key] === '') {
                return false;
            }
        }

        if ($event['specversion'] !== self::CLOUDEVENT_SPECVERSION) {
            return false;
        }
        if ($event['source'] !== self::CLOUDEVENT_SOURCE) {
            return false;
        }
        if ($event['type'] !== self::CLOUDEVENT_TYPE) {
            return false;
        }
        if ($event['contractid'] !== self::CONTRACT_ID) {
            return false;
        }
        if (strlen($event['auditchecksum']) !== 64 || !ctype_xdigit($event['auditchecksum'])) {
            return false;
        }

        return isset($event['data']) && is_array($event['data']);
    }
}
