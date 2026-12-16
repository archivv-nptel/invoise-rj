<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class TenantAuthorizer
{
    private const TENANT_ID_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,63}$/';

    public function normalizeTenantId(string $tenantId): string
    {
        $normalized = trim($tenantId);
        if (preg_match(self::TENANT_ID_PATTERN, $normalized) !== 1) {
            throw DomainException::validation('Invalid tenant identifier.', [
                'tenant_id' => $tenantId,
            ]);
        }

        return $normalized;
    }

    /**
     * @param list<string> $scopes
     */
    public function assertTenantAccess(
        string $actorTenantId,
        string $resourceTenantId,
        array $scopes = [],
        string $requiredScope = 'r20:f06:execute'
    ): void {
        $actor = $this->normalizeTenantId($actorTenantId);
        $resource = $this->normalizeTenantId($resourceTenantId);

        if (!hash_equals($actor, $resource)) {
            throw DomainException::forbidden('Cross-tenant access denied.', [
                'actor_tenant_id' => $actor,
                'resource_tenant_id' => $resource,
            ]);
        }

        if ($scopes !== []) {
            $authorized = in_array($requiredScope, $scopes, true)
                || in_array('*', $scopes, true)
                || in_array('r20:f06:*', $scopes, true);

            if (!$authorized) {
                throw DomainException::forbidden('Missing required authorization scope.', [
                    'tenant_id' => $actor,
                    'required_scope' => $requiredScope,
                    'granted_scopes' => $scopes,
                ]);
            }
        }
    }
}
