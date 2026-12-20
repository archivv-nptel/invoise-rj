<?php

declare(strict_types=1);

namespace App\Security;

final readonly class AuthenticatedPrincipal
{
    /**
     * @param  array<int, string>  $roles
     */
    public function __construct(
        public string $tenantId,
        public string $actorId,
        public array $roles,
        public string $authMethod,
        public string $credentialId,
    ) {
    }

    /**
     * @param  array<int, string>  $allowedRoles
     */
    public function hasAnyRole(array $allowedRoles): bool
    {
        if ($this->roles === []) {
            return false;
        }

        if ($allowedRoles === []) {
            return true;
        }

        foreach ($this->roles as $role) {
            if (in_array($role, $allowedRoles, true)) {
                return true;
            }
        }

        return false;
    }
}
