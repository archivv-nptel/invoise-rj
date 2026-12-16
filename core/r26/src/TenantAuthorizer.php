<?php

declare(strict_types=1);

namespace Core\R26;

class TenantAuthorizer
{
    private const ZED_TOKEN_PATTERN = '/^[A-Za-z0-9_.:=-]{8,128}\z/';

    /** @var array<string, list<string>> */
    private const ROLE_PERMISSIONS = [
        'viewer' => ['read', 'stream'],
        'reader' => ['read', 'stream'],
        'admin' => ['execute', 'transition', 'read', 'stream', 'webhook'],
        'billing_admin' => ['execute', 'transition', 'read', 'stream', 'webhook'],
        'finance_operator' => ['execute', 'transition', 'read', 'stream', 'webhook'],
        'crm_sync_operator' => ['execute', 'transition', 'read', 'stream', 'webhook'],
    ];

    /** @var list<string> */
    private const VALID_ACTIONS = ['execute', 'transition', 'read', 'stream', 'webhook'];

    /**
     * @param string|array<int|string, mixed>|null $actorRole
     * @return array{
     *     authorized: bool,
     *     tenant_id: string,
     *     action: string,
     *     matched_roles: list<string>,
     *     zed_token_verified: bool
     * }
     */
    public function authorize(
        string $action,
        ?string $actorTenantId,
        string|array|null $actorRole,
        ?string $resourceTenantId = null,
        ?string $zedToken = null
    ): array {
        $normalizedAction = strtolower(trim($action));

        if ($actorTenantId === null || trim($actorTenantId) === '') {
            throw new DomainException(
                'Authenticated tenant context is required.',
                'UNAUTHENTICATED_TENANT',
                401,
                ['action' => $normalizedAction]
            );
        }

        $normalizedActorTenant = trim($actorTenantId);

        if ($resourceTenantId !== null) {
            $normalizedResourceTenant = trim($resourceTenantId);
            if (
                $normalizedResourceTenant === ''
                || !hash_equals($normalizedActorTenant, $normalizedResourceTenant)
            ) {
                throw new DomainException(
                    'Access denied for target tenant resource.',
                    'CROSS_TENANT_ACCESS_DENIED',
                    403,
                    ['action' => $normalizedAction]
                );
            }
        }

        if ($zedToken !== null) {
            if (
                str_contains($zedToken, "\r")
                || str_contains($zedToken, "\n")
                || preg_match(self::ZED_TOKEN_PATTERN, $zedToken) !== 1
            ) {
                throw new DomainException(
                    'Invalid ZedToken format.',
                    'INVALID_ZED_TOKEN',
                    422,
                    ['action' => $normalizedAction]
                );
            }
        }

        if (!in_array($normalizedAction, self::VALID_ACTIONS, true)) {
            throw new DomainException(
                'Requested action is not permitted.',
                'FORBIDDEN_ACTION',
                403,
                ['action' => $normalizedAction]
            );
        }

        $roles = $this->normalizeRoles($actorRole);
        if ($roles === []) {
            throw new DomainException(
                'Actor role is missing or unrecognized.',
                'FORBIDDEN_ROLE',
                403,
                ['action' => $normalizedAction]
            );
        }

        $knownRoles = [];
        $matchedRoles = [];

        foreach ($roles as $role) {
            if (!isset(self::ROLE_PERMISSIONS[$role])) {
                continue;
            }
            $knownRoles[] = $role;
            if (in_array($normalizedAction, self::ROLE_PERMISSIONS[$role], true)) {
                $matchedRoles[] = $role;
            }
        }

        if ($knownRoles === []) {
            throw new DomainException(
                'Actor role is not recognized.',
                'FORBIDDEN_ROLE',
                403,
                ['action' => $normalizedAction]
            );
        }

        if ($matchedRoles === []) {
            throw new DomainException(
                'Actor role does not grant permission for this action.',
                'FORBIDDEN_ACTION',
                403,
                ['action' => $normalizedAction]
            );
        }

        return [
            'authorized' => true,
            'tenant_id' => $normalizedActorTenant,
            'action' => $normalizedAction,
            'matched_roles' => $matchedRoles,
            'zed_token_verified' => $zedToken !== null,
        ];
    }

    /**
     * @param string|array<int|string, mixed>|null $actorRole
     * @return list<string>
     */
    private function normalizeRoles(string|array|null $actorRole): array
    {
        if ($actorRole === null) {
            return [];
        }

        $rawRoles = is_array($actorRole) ? $actorRole : [$actorRole];
        $normalized = [];

        foreach ($rawRoles as $role) {
            if (!is_string($role)) {
                continue;
            }
            $trimmed = strtolower(trim($role));
            if ($trimmed !== '' && !in_array($trimmed, $normalized, true)) {
                $normalized[] = $trimmed;
            }
        }

        return $normalized;
    }
}
