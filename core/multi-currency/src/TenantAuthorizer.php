<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Fail-closed tenant isolation and local RBAC authorizer with optional ZedToken verification.
 */
final class TenantAuthorizer
{
    private const ZED_TOKEN_PATTERN = '/^[A-Za-z0-9_\-\.:=]{8,255}\z/';

    /** @var array<string, list<string>> */
    private const ROLE_PERMISSIONS = [
        'billing_reader' => ['read', 'stream'],
        'billing_operator' => ['read', 'stream', 'execute', 'transition'],
        'tax_operator' => ['read', 'stream', 'execute', 'transition'],
        'billing_admin' => ['read', 'stream', 'execute', 'transition', 'admin'],
        'tenant_admin' => ['read', 'stream', 'execute', 'transition', 'admin'],
    ];

    /**
     * Enforces fail-closed tenant authentication, isolation, optional ZedToken format, and RBAC permission.
     *
     * @param string|list<string>|null $actorRole
     * @return array{authorized: bool, tenant_id: string, role: string, action: string, zed_token: string|null}
     */
    public function authorize(
        string $action,
        ?string $actorTenantId,
        string|array|null $actorRole,
        ?string $resourceTenantId = null,
        ?string $zedToken = null
    ): array {
        $actor = $actorTenantId !== null ? trim($actorTenantId) : '';
        if ($actor === '') {
            throw new DomainException(
                'Authentication required: X-Tenant-Id header is missing.',
                'UNAUTHENTICATED_TENANT',
                401
            );
        }

        $roles = [];
        if (is_string($actorRole)) {
            $trimmedRole = strtolower(trim($actorRole));
            if ($trimmedRole !== '') {
                $roles[] = $trimmedRole;
            }
        } elseif (is_array($actorRole)) {
            foreach ($actorRole as $role) {
                $trimmedRole = strtolower(trim((string) $role));
                if ($trimmedRole !== '') {
                    $roles[] = $trimmedRole;
                }
            }
        }

        if ($roles === []) {
            throw new DomainException(
                'Authentication required: X-Actor-Role header is missing.',
                'UNAUTHENTICATED_ROLE',
                401
            );
        }

        if ($resourceTenantId !== null) {
            $this->assertTenantAccess($actor, $resourceTenantId);
        }

        $this->validateZedToken($zedToken);

        $normalizedAction = strtolower(trim($action));
        if ($normalizedAction === '' || !$this->isActionAllowed($roles, $normalizedAction)) {
            throw new DomainException(
                'Actor is not authorized to perform the requested action.',
                'RBAC_FORBIDDEN',
                403,
                [
                    'actor_tenant_id' => $actor,
                    'action' => $normalizedAction,
                ]
            );
        }

        return [
            'authorized' => true,
            'tenant_id' => $actor,
            'role' => $roles[0],
            'action' => $normalizedAction,
            'zed_token' => $zedToken,
        ];
    }

    public function assertTenantAccess(string $actorTenantId, string $resourceTenantId): void
    {
        $actor = trim($actorTenantId);
        $resource = trim($resourceTenantId);

        if ($actor === '' || $resource === '') {
            throw new DomainException(
                'Tenant context is required for resource access.',
                'TENANT_CONTEXT_REQUIRED',
                403
            );
        }

        if (!hash_equals($actor, $resource)) {
            throw new DomainException(
                'Cross-tenant resource access is forbidden.',
                'CROSS_TENANT_FORBIDDEN',
                403,
                [
                    'actor_tenant_id' => $actor,
                ]
            );
        }
    }

    public function validateZedToken(?string $zedToken): void
    {
        if ($zedToken === null || $zedToken === '') {
            return;
        }

        if (preg_match(self::ZED_TOKEN_PATTERN, $zedToken) !== 1) {
            throw new DomainException(
                'Malformed ZedToken header value.',
                'INVALID_ZED_TOKEN',
                422
            );
        }
    }

    /**
     * @param list<string> $roles
     */
    private function isActionAllowed(array $roles, string $action): bool
    {
        foreach ($roles as $role) {
            $permissions = self::ROLE_PERMISSIONS[$role] ?? [];
            if (in_array($action, $permissions, true)) {
                return true;
            }
        }

        return false;
    }
}
