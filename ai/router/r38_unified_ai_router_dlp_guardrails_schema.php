<?php

declare(strict_types=1);

namespace Ai\Router;

use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;

final class R38UnifiedAiRouterDlpGuardrailsSchema
{
    public const CONTRACT_ID = 'OWN-04';

    public const CONTRACT_SCHEMA = 'contracts.ai.router.openai.v1';

    public const API_BASE_PATH = '/api/v2/invoise_rj/r38-unified-ai-router-dlp-guardrails';

    public const CLOUDEVENT_SPECVERSION = '1.0';

    public const CLOUDEVENT_TYPE = 'com.meridian.r20.r38_unified_ai_router_dlp_guardrails.v1';

    public const CLOUDEVENT_SOURCE = '/invoise-rj/r20-f10';

    public const STATE_RECEIVED = 'RECEIVED';

    public const STATE_ROUTED = 'ROUTED';

    public const STATE_BLOCKED_DLP = 'BLOCKED_DLP';

    public const STATE_DEGRADED_FALLBACK = 'DEGRADED_FALLBACK';

    /** @var list<string> */
    public const VALID_STATES = [
        self::STATE_RECEIVED,
        self::STATE_ROUTED,
        self::STATE_BLOCKED_DLP,
        self::STATE_DEGRADED_FALLBACK,
    ];

    /** @var list<string> */
    private const VALID_ROLES = ['system', 'user', 'assistant', 'tool'];

    /** @var list<string> */
    private const VALID_DLP_POLICIES = [
        DlpGuardrailScanner::POLICY_REDACT,
        DlpGuardrailScanner::POLICY_BLOCK,
        DlpGuardrailScanner::POLICY_REDACT_ONLY,
    ];

    public function isValidState(string $state): bool
    {
        return in_array($state, self::VALID_STATES, true);
    }

    /**
     * Validates and normalizes an OWN-04 (contracts.ai.router.openai.v1) route request.
     *
     * @param array<string, mixed> $payload
     * @return array{
     *   contract: string,
     *   messages: list<array{role: string, content: string}>,
     *   routing: array<string, mixed>,
     *   dlp_policy: string,
     *   temperature: float,
     *   max_tokens: int,
     *   simulate_upstream_failure: bool
     * }
     */
    public function validateRouteRequest(array $payload): array
    {
        $rawMessages = $payload['messages'] ?? null;
        if (!is_array($rawMessages) || $rawMessages === [] || !array_is_list($rawMessages)) {
            throw new DomainException(
                'Field "messages" must be a non-empty list of chat messages.',
                'SCHEMA_VALIDATION_ERROR',
                422,
                ['field' => 'messages']
            );
        }

        /** @var list<array{role: string, content: string}> $messages */
        $messages = [];
        foreach ($rawMessages as $index => $msg) {
            if (!is_array($msg)) {
                throw new DomainException(
                    sprintf('Message at index %d must be an object.', $index),
                    'SCHEMA_VALIDATION_ERROR',
                    422,
                    ['field' => sprintf('messages.%d', $index)]
                );
            }

            $role = isset($msg['role']) && is_string($msg['role']) ? trim($msg['role']) : '';
            if (!in_array($role, self::VALID_ROLES, true)) {
                throw new DomainException(
                    sprintf('Message at index %d has invalid role "%s".', $index, $role),
                    'SCHEMA_VALIDATION_ERROR',
                    422,
                    ['field' => sprintf('messages.%d.role', $index), 'allowed' => self::VALID_ROLES]
                );
            }

            $content = isset($msg['content']) && is_string($msg['content']) ? $msg['content'] : '';
            if (trim($content) === '') {
                throw new DomainException(
                    sprintf('Message at index %d must have non-empty string content.', $index),
                    'SCHEMA_VALIDATION_ERROR',
                    422,
                    ['field' => sprintf('messages.%d.content', $index)]
                );
            }

            $messages[] = [
                'role' => $role,
                'content' => $content,
            ];
        }

        $dlpPolicy = isset($payload['dlp_policy']) && is_string($payload['dlp_policy'])
            ? trim($payload['dlp_policy'])
            : DlpGuardrailScanner::POLICY_REDACT;
        if (!in_array($dlpPolicy, self::VALID_DLP_POLICIES, true)) {
            throw new DomainException(
                sprintf('Invalid dlp_policy "%s".', $dlpPolicy),
                'SCHEMA_VALIDATION_ERROR',
                422,
                ['field' => 'dlp_policy', 'allowed' => self::VALID_DLP_POLICIES]
            );
        }

        $temperature = isset($payload['temperature']) && is_numeric($payload['temperature'])
            ? (float) $payload['temperature']
            : 0.2;
        if ($temperature < 0.0 || $temperature > 2.0) {
            throw new DomainException(
                'Field "temperature" must be between 0.0 and 2.0.',
                'SCHEMA_VALIDATION_ERROR',
                422,
                ['field' => 'temperature']
            );
        }

        $maxTokens = isset($payload['max_tokens']) && is_numeric($payload['max_tokens'])
            ? (int) $payload['max_tokens']
            : 512;
        if ($maxTokens < 1 || $maxTokens > 32768) {
            throw new DomainException(
                'Field "max_tokens" must be between 1 and 32768.',
                'SCHEMA_VALIDATION_ERROR',
                422,
                ['field' => 'max_tokens']
            );
        }

        $rawRouting = $payload['routing'] ?? [];
        if (!is_array($rawRouting)) {
            throw new DomainException(
                'Field "routing" must be an object.',
                'SCHEMA_VALIDATION_ERROR',
                422,
                ['field' => 'routing']
            );
        }

        /** @var array<string, mixed> $routing */
        $routing = [];
        foreach (['cost_weight', 'latency_weight', 'quality_weight', 'max_cost_per_1k', 'max_latency_ms', 'min_quality_score'] as $numericKey) {
            if (array_key_exists($numericKey, $rawRouting) && $rawRouting[$numericKey] !== null) {
                if (!is_numeric($rawRouting[$numericKey]) || (float) $rawRouting[$numericKey] < 0.0) {
                    throw new DomainException(
                        sprintf('Field "routing.%s" must be a non-negative number.', $numericKey),
                        'SCHEMA_VALIDATION_ERROR',
                        422,
                        ['field' => 'routing.' . $numericKey]
                    );
                }
                $routing[$numericKey] = (float) $rawRouting[$numericKey];
            }
        }

        if (isset($rawRouting['min_max_tokens'])) {
            if (!is_numeric($rawRouting['min_max_tokens']) || (int) $rawRouting['min_max_tokens'] < 1) {
                throw new DomainException(
                    'Field "routing.min_max_tokens" must be a positive integer.',
                    'SCHEMA_VALIDATION_ERROR',
                    422,
                    ['field' => 'routing.min_max_tokens']
                );
            }
            $routing['min_max_tokens'] = (int) $rawRouting['min_max_tokens'];
        }

        if (isset($rawRouting['require_tools'])) {
            $routing['require_tools'] = (bool) $rawRouting['require_tools'];
        }

        if (isset($rawRouting['preferred_model']) && is_string($rawRouting['preferred_model'])) {
            $routing['preferred_model'] = trim($rawRouting['preferred_model']);
        }

        $simulateFailure = isset($payload['simulate_upstream_failure']) && (bool) $payload['simulate_upstream_failure'];

        return [
            'contract' => self::CONTRACT_SCHEMA,
            'messages' => $messages,
            'routing' => $routing,
            'dlp_policy' => $dlpPolicy,
            'temperature' => $temperature,
            'max_tokens' => $maxTokens,
            'simulate_upstream_failure' => $simulateFailure,
        ];
    }

    /**
     * Builds a CloudEvents 1.0 compliant envelope for R20-F10.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $traceId,
        string $tenantId,
        string $status,
        string $auditChecksum,
        array $data
    ): array {
        if (!$this->isValidState($status)) {
            throw new DomainException(
                sprintf('Invalid routing trace state "%s".', $status),
                'INVALID_TRACE_STATE',
                422
            );
        }

        $now = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DateTimeInterface::ATOM);

        return [
            'specversion' => self::CLOUDEVENT_SPECVERSION,
            'id' => 'evt-' . $traceId,
            'source' => self::CLOUDEVENT_SOURCE,
            'type' => self::CLOUDEVENT_TYPE,
            'datacontenttype' => 'application/json',
            'dataschema' => self::CONTRACT_SCHEMA,
            'subject' => sprintf('tenant/%s/trace/%s', $tenantId, $traceId),
            'time' => $now,
            'tenantid' => $tenantId,
            'auditchecksum' => $auditChecksum,
            'data' => array_merge($data, [
                'trace_id' => $traceId,
                'tenant_id' => $tenantId,
                'status' => $status,
                'contract' => self::CONTRACT_ID,
                'audit_checksum' => $auditChecksum,
            ]),
        ];
    }
}
