<?php

declare(strict_types=1);

namespace Core\Client;

final class TenantAuthorizer
{
    /** @var array<string, list<string>> */
    private const ROLE_PERMISSIONS = [
        'viewer' => ['read', 'stream'],
        'reader' => ['read', 'stream'],
        'portal_client' => ['read', 'stream'],
        'portal_operator' => ['execute', 'transition', 'read', 'stream'],
        'finance_operator' => ['execute', 'transition', 'read', 'stream'],
        'billing_admin' => ['execute', 'transition', 'read', 'stream'],
        'admin' => ['execute', 'transition', 'read', 'stream'],
    ];

    /**
     * @param string|array<int|string, mixed>|null $actorRole
     * @return array{
     *     authorized: true,
     *     tenant_id: string,
     *     action: string,
     *     roles: list<string>,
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
        if ($actorTenantId === null || trim($actorTenantId) === '') {
            throw new DomainException(
                'UNAUTHENTICATED_TENANT',
                'Authenticated tenant identifier is required.',
                401
            );
        }

        if (preg_match('/[\r\n\0]/', $actorTenantId) === 1) {
            throw new DomainException(
                'INVALID_TENANT_ID',
                'Tenant identifier contains illegal control characters.',
                422
            );
        }

        if ($resourceTenantId !== null) {
            if (
                trim($resourceTenantId) === ''
                || preg_match('/[\r\n\0]/', $resourceTenantId) === 1
                || !hash_equals($actorTenantId, $resourceTenantId)
            ) {
                throw new DomainException(
                    'CROSS_TENANT_ACCESS_DENIED',
                    'Access to resources belonging to another tenant is denied.',
                    403,
                    ['actor_tenant_id' => $actorTenantId]
                );
            }
        }

        if ($zedToken !== null) {
            if (
                trim($zedToken) === ''
                || preg_match('/[\r\n\0]/', $zedToken) === 1
                || preg_match('/^[A-Za-z0-9._:+\/=-]{8,256}$/', $zedToken) !== 1
            ) {
                throw new DomainException(
                    'INVALID_ZED_TOKEN',
                    'Provided ZedToken is invalid or malformed.',
                    422
                );
            }
        }

        $roles = $this->normalizeRoles($actorRole);
        $recognizedRoles = [];
        foreach ($roles as $role) {
            if (array_key_exists($role, self::ROLE_PERMISSIONS)) {
                $recognizedRoles[] = $role;
            }
        }

        if ($recognizedRoles === []) {
            throw new DomainException(
                'FORBIDDEN_ROLE',
                'Actor does not hold a recognized role for payment portal operations.',
                403,
                ['provided_roles' => $roles]
            );
        }

        $normalizedAction = strtolower(trim($action));
        if ($normalizedAction === '') {
            throw new DomainException(
                'FORBIDDEN_ACTION',
                'Requested action is empty or unrecognized.',
                403
            );
        }

        $allowed = false;
        foreach ($recognizedRoles as $role) {
            if (in_array($normalizedAction, self::ROLE_PERMISSIONS[$role], true)) {
                $allowed = true;
                break;
            }
        }

        if (!$allowed) {
            throw new DomainException(
                'FORBIDDEN_ACTION',
                sprintf('Action "%s" is forbidden for the actor role.', $normalizedAction),
                403,
                [
                    'action' => $normalizedAction,
                    'roles' => $recognizedRoles,
                ]
            );
        }

        return [
            'authorized' => true,
            'tenant_id' => $actorTenantId,
            'action' => $normalizedAction,
            'roles' => $recognizedRoles,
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

        foreach ($rawRoles as $entry) {
            if (!is_string($entry)) {
                continue;
            }
            $trimmed = strtolower(trim($entry));
            if ($trimmed !== '' && !in_array($trimmed, $normalized, true)) {
                $normalized[] = $trimmed;
            }
        }

        return $normalized;
    }
}
