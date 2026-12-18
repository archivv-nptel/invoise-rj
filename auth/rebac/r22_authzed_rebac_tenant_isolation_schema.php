<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class R22AuthzedRebacTenantIsolationSchema
{
    public const FEATURE_ID = 'R20-F09';
    public const CONTRACT_ID = 'OWN-19';
    public const CONTRACT_PACKAGE = 'contracts.auth.rebac.grpc.v1';
    public const API_BASE_PATH = '/api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation';
    public const EVENT_TYPE = 'com.meridian.r20.r22_authzed_rebac_tenant_isolation.v1';
    public const EVENT_SOURCE = '/invoise-rj/r20-f09';
    public const SLA_TARGET_AVAILABILITY_PCT = 99.95;
    public const DEGRADED_FALLBACK_BUDGET_MS = 500.0;

    public const STATE_RECEIVED = 'RECEIVED';
    public const STATE_EVALUATED = 'EVALUATED';
    public const STATE_REPLAYED = 'REPLAYED';
    public const STATE_DEGRADED_FALLBACK = 'DEGRADED_FALLBACK';
    public const STATE_DENIED = 'DENIED';

    /** @var list<string> */
    public const VALID_STATES = [
        self::STATE_RECEIVED,
        self::STATE_EVALUATED,
        self::STATE_REPLAYED,
        self::STATE_DEGRADED_FALLBACK,
        self::STATE_DENIED,
    ];

    public static function validateTenantId(string $tenantId): string
    {
        $trimmed = trim($tenantId);
        if (preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/', $trimmed) !== 1) {
            throw DomainException::validation(
                'Invalid or missing X-Tenant-Id header.',
                ['header' => 'X-Tenant-Id'],
            );
        }

        return $trimmed;
    }

    public static function validateIdempotencyKey(string $idempotencyKey): string
    {
        $trimmed = trim($idempotencyKey);
        if ($trimmed === '' || strlen($trimmed) > 128 || preg_match('/^[a-zA-Z0-9._:-]+$/', $trimmed) !== 1) {
            throw DomainException::validation(
                'Invalid or missing Idempotency-Key header.',
                ['header' => 'Idempotency-Key'],
            );
        }

        return $trimmed;
    }

    public static function isValidState(string $state): bool
    {
        return in_array($state, self::VALID_STATES, true);
    }

    /**
     * Validate an OWN-19 ReBAC permission check payload.
     *
     * @param array<string, mixed> $payload
     * @return array{
     *     subject: string,
     *     relation: string,
     *     object: string,
     *     context: array<string, mixed>,
     *     consistency_token: ?string,
     *     simulate_upstream_failure: bool
     * }
     */
    public static function validateCheckPayload(array $payload, RebacTupleEvaluator $evaluator): array
    {
        $subject = isset($payload['subject']) && is_string($payload['subject']) ? trim($payload['subject']) : '';
        $relation = isset($payload['relation']) && is_string($payload['relation']) ? strtolower(trim($payload['relation'])) : '';
        $object = isset($payload['object']) && is_string($payload['object']) ? trim($payload['object']) : '';

        if (($subject === '' || $relation === '' || $object === '') && isset($payload['tuple']) && is_string($payload['tuple'])) {
            $parsed = $evaluator->parseTuple($payload['tuple']);
            $subject = $parsed['subject'];
            $relation = $parsed['relation'];
            $object = $parsed['object'];
        }

        if ($subject === '' || $relation === '' || $object === '') {
            throw DomainException::validation(
                'ReBAC check requires subject, relation, and object (or a valid subject#relation@object tuple).',
                ['contract' => self::CONTRACT_ID],
            );
        }

        if (preg_match('/^[a-zA-Z0-9_:-]{1,64}$/', $relation) !== 1) {
            throw DomainException::validation(
                'Invalid relation identifier.',
                ['field' => 'relation'],
            );
        }

        $context = [];
        if (isset($payload['context'])) {
            if (!is_array($payload['context'])) {
                throw DomainException::validation('Context must be an associative object.', ['field' => 'context']);
            }
            foreach ($payload['context'] as $k => $v) {
                $context[(string) $k] = $v;
            }
        }

        $consistencyToken = null;
        if (isset($payload['consistency_token']) && is_string($payload['consistency_token'])) {
            $token = trim($payload['consistency_token']);
            if ($token !== '') {
                if (preg_match('/[\r\n\0]/', $token) === 1 || strlen($token) > 128) {
                    throw DomainException::validation('Invalid consistency_token.', ['field' => 'consistency_token']);
                }
                $consistencyToken = $token;
            }
        }

        $simulateFailure = isset($payload['simulate_upstream_failure']) && $payload['simulate_upstream_failure'] === true;

        return [
            'subject' => $subject,
            'relation' => $relation,
            'object' => $object,
            'context' => $context,
            'consistency_token' => $consistencyToken,
            'simulate_upstream_failure' => $simulateFailure,
        ];
    }

    /**
     * Build a CloudEvents 1.0 compliant envelope for R20-F09.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public static function buildCloudEvent(
        string $incidentId,
        string $tenantId,
        string $status,
        array $data,
        string $auditChecksum,
    ): array {
        if (!self::isValidState($status)) {
            throw DomainException::validation('Invalid incident state for CloudEvent.', ['status' => $status]);
        }

        return [
            'specversion' => '1.0',
            'id' => 'ce-' . $incidentId,
            'source' => self::EVENT_SOURCE,
            'type' => self::EVENT_TYPE,
            'datacontenttype' => 'application/json',
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'subject' => sprintf('tenant:%s/incident:%s', $tenantId, $incidentId),
            'tenantid' => $tenantId,
            'contract' => self::CONTRACT_ID,
            'contractpackage' => self::CONTRACT_PACKAGE,
            'status' => $status,
            'auditchecksum' => $auditChecksum,
            'data' => $data,
        ];
    }
}
