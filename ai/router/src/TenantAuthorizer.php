<?php

declare(strict_types=1);

namespace Ai\Router;

final class TenantAuthorizer
{
    public const SCOPE_READ = 'r20:f10:read';

    public const SCOPE_EXECUTE = 'r20:f10:execute';

    public const SCOPE_WILDCARD = 'r20:f10:*';

    private const TENANT_ID_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/';

    public function validateTenantId(?string $tenantId): string
    {
        $normalized = trim((string) ($tenantId ?? ''));

        if ($normalized === '') {
            throw new DomainException(
                'Missing required X-Tenant-Id header.',
                'MISSING_TENANT_ID',
                400
            );
        }

        if (preg_match(self::TENANT_ID_PATTERN, $normalized) !== 1) {
            throw new DomainException(
                'Invalid X-Tenant-Id format.',
                'INVALID_TENANT_ID',
                400,
                ['tenant_id' => $normalized]
            );
        }

        return $normalized;
    }

    /**
     * @return list<string>
     */
    public function parseScopes(?string $scopeHeader): array
    {
        $raw = trim((string) ($scopeHeader ?? ''));
        if ($raw === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY);
        if (!is_array($parts)) {
            return [];
        }

        $unique = [];
        foreach ($parts as $scope) {
            $trimmed = trim($scope);
            if ($trimmed !== '' && !in_array($trimmed, $unique, true)) {
                $unique[] = $trimmed;
            }
        }

        return $unique;
    }

    /**
     * @param list<string> $grantedScopes
     */
    public function assertScope(array $grantedScopes, string $requiredScope): void
    {
        if (
            in_array($requiredScope, $grantedScopes, true)
            || in_array(self::SCOPE_WILDCARD, $grantedScopes, true)
            || in_array('*', $grantedScopes, true)
        ) {
            return;
        }

        throw new DomainException(
            sprintf('Missing required scope: %s.', $requiredScope),
            'INSUFFICIENT_SCOPE',
            403,
            [
                'required_scope' => $requiredScope,
                'granted_scopes' => $grantedScopes,
            ]
        );
    }

    public function assertTenantOwnership(string $authenticatedTenantId, string $resourceTenantId): void
    {
        if (!hash_equals($authenticatedTenantId, $resourceTenantId)) {
            throw new DomainException(
                'Cross-tenant access denied.',
                'CROSS_TENANT_IDOR_DENIED',
                403,
                ['tenant_id' => $authenticatedTenantId]
            );
        }
    }
}
