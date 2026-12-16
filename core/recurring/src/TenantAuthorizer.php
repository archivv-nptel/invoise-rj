<?php

declare(strict_types=1);

namespace Core\Recurring;

final class TenantAuthorizer
{
    private const ZED_TOKEN_PATTERN = '/^[A-Za-z0-9_\-\.:=]{8,255}\z/';

    /** @var list<string> */
    private const ADMIN_ROLES = [
        'billing_admin',
        'tenant_admin',
    ];

    /** @var list<string> */
    private const OPERATOR_ROLES = [
        'billing_operator',
        'dunning_operator',
    ];

    /** @var list<string> */
    private const READER_ROLES = [
        'billing_reader',
        'dunning_reader',
        'auditor',
    ];

    /** @var list<string> */
    private const READ_ACTIONS = [
        'read',
        'get',
        'list',
        'view',
        'stream',
        'sse',
        'audit',
        'health',
        'metrics',
        'recurring.read',
        'recurring.list',
        'recurring.stream',
        'recurring.audit',
    ];

    /** @var list<string> */
    private const OPERATOR_ACTIONS = [
        'execute',
        'sync',
        'transition',
        'compact',
        'dunning',
        'dunning_evaluate',
        'create',
        'update',
        'write',
        'recurring.execute',
        'recurring.sync',
        'recurring.transition',
        'recurring.compact',
        'recurring.dunning',
    ];

    /** @var list<string> */
    private const ADMIN_ACTIONS = [
        'admin',
        'delete',
        'configure',
        'policy_update',
        'recurring.admin',
        'recurring.delete',
        'recurring.configure',
    ];

    /**
     * @param string|list<string>|null $actorRole
     * @return array{
     *     authorized: bool,
     *     tenant_id: string,
     *     roles: list<string>,
     *     action: string,
     *     zed_token: ?string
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
        if ($normalizedAction === '') {
            throw new DomainException(
                'Authorization action must be a non-empty string.',
                'INVALID_ACTION',
                422
            );
        }

        $normalizedZedToken = null;
        if ($zedToken !== null && $zedToken !== '') {
            if (preg_match(self::ZED_TOKEN_PATTERN, $zedToken) !== 1) {
                throw new DomainException(
                    'Provided ZedToken is malformed.',
                    'INVALID_ZED_TOKEN',
                    422
                );
            }
            $normalizedZedToken = $zedToken;
        }

        $normalizedActorTenant = $actorTenantId !== null ? trim($actorTenantId) : '';
        if ($normalizedActorTenant === '') {
            throw new DomainException(
                'Authentication context requires a valid tenant identifier.',
                'UNAUTHENTICATED_TENANT',
                401
            );
        }

        if ($resourceTenantId !== null) {
            $normalizedResourceTenant = trim($resourceTenantId);
            if ($normalizedResourceTenant === '' || !hash_equals($normalizedActorTenant, $normalizedResourceTenant)) {
                throw new DomainException(
                    'Cross-tenant access is forbidden.',
                    'CROSS_TENANT_FORBIDDEN',
                    403
                );
            }
        }

        $roles = $this->normalizeRoles($actorRole);
        if ($roles === []) {
            throw new DomainException(
                'Actor has no recognized roles for recurring subscription operations.',
                'FORBIDDEN_ROLE',
                403
            );
        }

        $permitted = false;
        foreach ($roles as $role) {
            if ($this->rolePermitsAction($role, $normalizedAction)) {
                $permitted = true;
                break;
            }
        }

        if (!$permitted) {
            throw new DomainException(
                sprintf('Action "%s" is not permitted for the provided role.', $normalizedAction),
                'FORBIDDEN_ACTION',
                403
            );
        }

        return [
            'authorized' => true,
            'tenant_id' => $normalizedActorTenant,
            'roles' => $roles,
            'action' => $normalizedAction,
            'zed_token' => $normalizedZedToken,
        ];
    }

    /**
     * @param string|list<string>|null $actorRole
     * @return list<string>
     */
    private function normalizeRoles(string|array|null $actorRole): array
    {
        if ($actorRole === null) {
            return [];
        }

        $rawRoles = is_array($actorRole)
            ? $actorRole
            : explode(',', $actorRole);

        $knownRoles = array_merge(self::ADMIN_ROLES, self::OPERATOR_ROLES, self::READER_ROLES);
        $recognized = [];

        foreach ($rawRoles as $role) {
            $normalized = strtolower(trim((string) $role));
            if ($normalized !== '' && in_array($normalized, $knownRoles, true) && !in_array($normalized, $recognized, true)) {
                $recognized[] = $normalized;
            }
        }

        return $recognized;
    }

    private function rolePermitsAction(string $role, string $action): bool
    {
        if (in_array($role, self::ADMIN_ROLES, true)) {
            return in_array($action, self::READ_ACTIONS, true)
                || in_array($action, self::OPERATOR_ACTIONS, true)
                || in_array($action, self::ADMIN_ACTIONS, true);
        }

        if (in_array($role, self::OPERATOR_ROLES, true)) {
            return in_array($action, self::READ_ACTIONS, true)
                || in_array($action, self::OPERATOR_ACTIONS, true);
        }

        if (in_array($role, self::READER_ROLES, true)) {
            return in_array($action, self::READ_ACTIONS, true);
        }

        return false;
    }
}
