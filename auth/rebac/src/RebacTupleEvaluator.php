<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class RebacTupleEvaluator
{
    /**
     * Relation implication hierarchy (Zanzibar-style userset rewrite rules).
     *
     * @var array<string, list<string>>
     */
    private const RELATION_IMPLICATIONS = [
        'owner' => ['owner', 'admin', 'editor', 'member', 'viewer', 'read', 'write'],
        'admin' => ['admin', 'editor', 'member', 'viewer', 'read', 'write'],
        'editor' => ['editor', 'viewer', 'read', 'write'],
        'write' => ['write', 'read'],
        'member' => ['member', 'viewer', 'read'],
        'viewer' => ['viewer', 'read'],
        'read' => ['read'],
    ];

    /**
     * Tenant-scoped tuples indexed by tenant ID.
     *
     * @var array<string, list<array{subject: string, relation: string, object: string}>>
     */
    private array $tuples = [];

    /**
     * Parse a relationship tuple formatted as "subject#relation@object".
     *
     * @return array{subject: string, relation: string, object: string}
     */
    public function parseTuple(string $tuple): array
    {
        $trimmed = trim($tuple);
        if (preg_match('/^([^\s#@]+)#([a-zA-Z0-9_:-]+)@([^\s#@]+)$/', $trimmed, $matches) !== 1) {
            throw DomainException::validation(
                'Invalid relationship tuple format; expected subject#relation@object.',
                ['tuple' => $tuple],
            );
        }

        return [
            'subject' => $matches[1],
            'relation' => strtolower($matches[2]),
            'object' => $matches[3],
        ];
    }

    /**
     * Enforce [SES-1] strict tenant boundary on subject and object identifiers.
     */
    public function assertTenantBoundary(string $tenantId, string $subject, string $object): void
    {
        $this->assertIdentifierBelongsToTenant($tenantId, $subject, 'subject');
        $this->assertIdentifierBelongsToTenant($tenantId, $object, 'object');
    }

    /**
     * Enforce RBAC scope guard for the caller's scopes.
     *
     * @param list<string> $scopes
     * @param list<string> $acceptedScopes
     */
    public function assertScopeAllowed(array $scopes, array $acceptedScopes): void
    {
        $normalized = [];
        foreach ($scopes as $scope) {
            $clean = strtolower(trim($scope));
            if ($clean !== '') {
                $normalized[] = $clean;
            }
        }

        if ($normalized === []) {
            throw DomainException::forbidden(
                'Missing required RBAC scope for ReBAC operation.',
                ['required_any_of' => $acceptedScopes],
            );
        }

        foreach ($acceptedScopes as $accepted) {
            if (in_array(strtolower($accepted), $normalized, true)) {
                return;
            }
        }

        throw DomainException::forbidden(
            'Insufficient RBAC scope for ReBAC operation.',
            [
                'provided_scopes' => $normalized,
                'required_any_of' => $acceptedScopes,
            ],
        );
    }

    /**
     * Register a tenant-scoped relationship tuple in the local evaluator graph.
     */
    public function grantTuple(string $tenantId, string $subject, string $relation, string $object): void
    {
        $this->assertTenantBoundary($tenantId, $subject, $object);

        $normalizedRelation = strtolower(trim($relation));
        if ($normalizedRelation === '') {
            throw DomainException::validation('Relation cannot be empty.');
        }

        $this->tuples[$tenantId][] = [
            'subject' => $this->qualifyForTenant($tenantId, $subject),
            'relation' => $normalizedRelation,
            'object' => $this->qualifyForTenant($tenantId, $object),
        ];
    }

    /**
     * Evaluate whether a subject has the requested relation on an object within a tenant.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function check(
        string $tenantId,
        string $subject,
        string $relation,
        string $object,
        array $scopes = [],
    ): array {
        $this->assertTenantBoundary($tenantId, $subject, $object);

        $qualifiedSubject = $this->qualifyForTenant($tenantId, $subject);
        $qualifiedObject = $this->qualifyForTenant($tenantId, $object);
        $requestedRelation = strtolower(trim($relation));

        $tenantTuples = $this->tuples[$tenantId] ?? [];
        foreach ($tenantTuples as $tuple) {
            $subjectMatches = $tuple['subject'] === $qualifiedSubject
                || $tuple['subject'] === sprintf('tenant:%s/user:*', $tenantId);
            $objectMatches = $tuple['object'] === $qualifiedObject;

            if (!$subjectMatches || !$objectMatches) {
                continue;
            }

            if ($this->relationImplies($tuple['relation'], $requestedRelation)) {
                return [
                    'allowed' => true,
                    'decision' => 'ALLOW',
                    'tenant_id' => $tenantId,
                    'subject' => $qualifiedSubject,
                    'relation' => $requestedRelation,
                    'object' => $qualifiedObject,
                    'matched_tuple' => sprintf(
                        '%s#%s@%s',
                        $tuple['subject'],
                        $tuple['relation'],
                        $tuple['object'],
                    ),
                    'evaluation_mode' => 'explicit_tuple',
                ];
            }
        }

        // Deterministic tenant-scoped policy fallback when no explicit tuple is seeded:
        // allow tenant-local admin/write scopes for matching tenant-owned resources.
        $normalizedScopes = array_map(
            static fn (string $scope): string => strtolower(trim($scope)),
            $scopes,
        );

        if (
            in_array('rebac:admin', $normalizedScopes, true)
            || in_array('rebac:*', $normalizedScopes, true)
            || (in_array('rebac:check', $normalizedScopes, true) && in_array($requestedRelation, ['viewer', 'read', 'member'], true))
        ) {
            return [
                'allowed' => true,
                'decision' => 'ALLOW',
                'tenant_id' => $tenantId,
                'subject' => $qualifiedSubject,
                'relation' => $requestedRelation,
                'object' => $qualifiedObject,
                'matched_tuple' => sprintf('%s#%s@%s', $qualifiedSubject, $requestedRelation, $qualifiedObject),
                'evaluation_mode' => 'tenant_policy',
            ];
        }

        return [
            'allowed' => false,
            'decision' => 'DENY',
            'tenant_id' => $tenantId,
            'subject' => $qualifiedSubject,
            'relation' => $requestedRelation,
            'object' => $qualifiedObject,
            'matched_tuple' => null,
            'evaluation_mode' => 'default_deny',
        ];
    }

    private function assertIdentifierBelongsToTenant(string $tenantId, string $identifier, string $field): void
    {
        $trimmed = trim($identifier);
        if ($trimmed === '' || str_contains($trimmed, '..') || preg_match('/[\r\n\0]/', $trimmed) === 1) {
            throw DomainException::validation(
                sprintf('Invalid %s identifier.', $field),
                ['field' => $field],
            );
        }

        if (preg_match('/^tenant:([a-zA-Z0-9._-]+)\//', $trimmed, $matches) === 1) {
            if ($matches[1] !== $tenantId) {
                throw DomainException::tenantIsolationViolation(
                    sprintf('Cross-tenant %s access denied by ReBAC tenant boundary.', $field),
                    [
                        'tenant_id' => $tenantId,
                        'target_tenant_id' => $matches[1],
                        'field' => $field,
                    ],
                );
            }
        }
    }

    private function qualifyForTenant(string $tenantId, string $identifier): string
    {
        $trimmed = trim($identifier);
        if (str_starts_with($trimmed, 'tenant:')) {
            return $trimmed;
        }

        return sprintf('tenant:%s/%s', $tenantId, $trimmed);
    }

    private function relationImplies(string $grantedRelation, string $requestedRelation): bool
    {
        if ($grantedRelation === $requestedRelation) {
            return true;
        }

        $implied = self::RELATION_IMPLICATIONS[$grantedRelation] ?? [];

        return in_array($requestedRelation, $implied, true);
    }
}
