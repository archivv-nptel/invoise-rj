<?php

declare(strict_types=1);

namespace Integrations\N8n;

final class TenantAuthorizer
{
    public const SCOPE_READ = 'r20:f13:read';

    public const SCOPE_EXECUTE = 'r20:f13:execute';

    private const TENANT_ID_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/';

    public static function validateTenantId(?string $tenantId): string
    {
        if ($tenantId === null) {
            throw DomainException::unauthorized('Missing X-Tenant-Id header.', [
                'header' => 'X-Tenant-Id',
            ], 'TENANT_REQUIRED');
        }

        $trimmed = trim($tenantId);
        if ($trimmed === '') {
            throw DomainException::unauthorized('Empty X-Tenant-Id header.', [
                'header' => 'X-Tenant-Id',
            ], 'TENANT_REQUIRED');
        }

        if (preg_match(self::TENANT_ID_PATTERN, $trimmed) !== 1) {
            throw DomainException::forbidden('Invalid X-Tenant-Id format.', [
                'header' => 'X-Tenant-Id',
            ], 'INVALID_TENANT_ID');
        }

        return $trimmed;
    }

    /**
     * @return list<string>
     */
    public static function parseScopes(?string $scopesHeader): array
    {
        if ($scopesHeader === null) {
            return [];
        }

        $trimmed = trim($scopesHeader);
        if ($trimmed === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', $trimmed);
        if (! is_array($parts)) {
            return [];
        }

        $scopes = [];
        foreach ($parts as $part) {
            $scope = trim($part);
            if ($scope !== '' && ! in_array($scope, $scopes, true)) {
                $scopes[] = $scope;
            }
        }

        return $scopes;
    }

    /**
     * @param list<string> $scopes
     */
    public static function assertScope(array $scopes, string $requiredScope): void
    {
        if (! in_array($requiredScope, $scopes, true)) {
            throw DomainException::forbidden(
                sprintf('Missing required scope: %s.', $requiredScope),
                [
                    'required_scope' => $requiredScope,
                    'granted_scopes' => $scopes,
                ],
                'INSUFFICIENT_SCOPE'
            );
        }
    }

    public static function assertTenantOwnership(string $requestTenantId, string $resourceTenantId): void
    {
        if (! hash_equals($resourceTenantId, $requestTenantId)) {
            throw DomainException::forbidden(
                'Cross-tenant access denied.',
                [
                    'request_tenant_id' => $requestTenantId,
                ],
                'CROSS_TENANT_IDOR_DENIED'
            );
        }
    }
}
