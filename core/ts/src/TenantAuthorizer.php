<?php

declare(strict_types=1);

namespace Core\Ts;

class TenantAuthorizer
{
    /** @var list<string> */
    public const ALLOWED_ROLES = [
        'billing_admin',
        'billing_operator',
        'billing_reader',
        'service_sidecar',
    ];

    /** @var list<string> */
    public const WRITE_ROLES = [
        'billing_admin',
        'billing_operator',
        'service_sidecar',
    ];

    /** @var list<string> */
    public const WRITE_ACTIONS = [
        'execute',
        'transition',
    ];

    /** @var list<string> */
    public const READ_ACTIONS = [
        'read',
        'stream',
    ];

    /**
     * @return array{
     *     authorized: bool,
     *     tenant_id: string,
     *     role: string,
     *     zed_token: string|null
     * }
     */
    public function authorize(
        string $action,
        ?string $actorTenantId,
        ?string $actorRole,
        ?string $resourceTenantId = null,
        ?string $zedToken = null
    ): array {
        if ($actorTenantId === null || trim($actorTenantId) === '') {
            throw new DomainException(
                'Missing actor tenant identity.',
                'UNAUTHORIZED_TENANT',
                401
            );
        }

        $tenantId = trim($actorTenantId);

        if ($actorRole === null || trim($actorRole) === '' || !in_array($actorRole, self::ALLOWED_ROLES, true)) {
            throw new DomainException(
                'Missing or unrecognized billing role.',
                'FORBIDDEN_ROLE',
                403,
                ['role' => $actorRole]
            );
        }

        if (in_array($action, self::WRITE_ACTIONS, true)) {
            if (!in_array($actorRole, self::WRITE_ROLES, true)) {
                throw new DomainException(
                    sprintf('Role "%s" is not permitted to perform write action "%s".', $actorRole, $action),
                    'INSUFFICIENT_ROLE',
                    403,
                    ['action' => $action, 'role' => $actorRole]
                );
            }
        } elseif (!in_array($action, self::READ_ACTIONS, true)) {
            throw new DomainException(
                sprintf('Unsupported authorization action "%s".', $action),
                'FORBIDDEN_ACTION',
                403,
                ['action' => $action]
            );
        }

        if ($resourceTenantId !== null && trim($resourceTenantId) !== '') {
            $normalizedResourceTenant = trim($resourceTenantId);
            if (!hash_equals($tenantId, $normalizedResourceTenant)) {
                throw new DomainException(
                    'Cross-tenant resource access is forbidden.',
                    'CROSS_TENANT_FORBIDDEN',
                    403,
                    [
                        'actor_tenant_id' => $tenantId,
                    ]
                );
            }
        }

        $validatedZedToken = $this->validateZedToken($zedToken);

        return [
            'authorized' => true,
            'tenant_id' => $tenantId,
            'role' => $actorRole,
            'zed_token' => $validatedZedToken,
        ];
    }

    public function validateZedToken(?string $zedToken): ?string
    {
        if ($zedToken === null || $zedToken === '') {
            return null;
        }

        if (preg_match('/^[A-Za-z0-9._:=+\/-]{8,255}$/', $zedToken) !== 1) {
            throw new DomainException(
                'Malformed ReBAC ZedToken format.',
                'INVALID_ZED_TOKEN',
                422
            );
        }

        return $zedToken;
    }
}
