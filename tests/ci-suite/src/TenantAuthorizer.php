<?php

declare(strict_types=1);

namespace CiSuite\Quality;

final class TenantAuthorizer
{
    public const SCOPE_READ = 'r20:f15:read';
    public const SCOPE_EXECUTE = 'r20:f15:execute';

    private const TENANT_ID_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,63}$/';

    public function validateTenantId(?string $tenantId): string
    {
        if ($tenantId === null || trim($tenantId) === '') {
            throw DomainException::unauthorized('Missing X-Tenant-Id header.', [
                'header' => 'X-Tenant-Id',
            ]);
        }

        $normalized = trim($tenantId);

        if (preg_match(self::TENANT_ID_PATTERN, $normalized) !== 1) {
            throw DomainException::validation('Invalid X-Tenant-Id format.', [
                'header' => 'X-Tenant-Id',
            ]);
        }

        return $normalized;
    }

    /**
     * @return list<string>
     */
    public function parseScopes(?string $rawScopes): array
    {
        if ($rawScopes === null || trim($rawScopes) === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', trim($rawScopes));
        if ($parts === false) {
            return [];
        }

        $scopes = [];
        foreach ($parts as $part) {
            $candidate = strtolower(trim($part));
            if ($candidate !== '' && !in_array($candidate, $scopes, true)) {
                $scopes[] = $candidate;
            }
        }

        return $scopes;
    }

    /**
     * @param list<string> $scopes
     */
    public function authorize(string $tenantId, array $scopes, string $requiredScope): string
    {
        $validTenantId = $this->validateTenantId($tenantId);
        $normalizedRequired = strtolower(trim($requiredScope));

        $normalizedScopes = [];
        foreach ($scopes as $scope) {
            $normalizedScopes[] = strtolower(trim($scope));
        }

        if (!in_array($normalizedRequired, $normalizedScopes, true)) {
            throw DomainException::forbidden('Insufficient RBAC scope for CI quality suite operation.', [
                'required_scope' => $normalizedRequired,
                'tenant_id' => $validTenantId,
            ]);
        }

        return $validTenantId;
    }

    public function assertTenantOwnership(string $authenticatedTenantId, string $resourceTenantId): void
    {
        if (!hash_equals($authenticatedTenantId, $resourceTenantId)) {
            throw DomainException::forbidden('Cross-tenant resource access denied.', [
                'reason' => 'IDOR_TENANT_MISMATCH',
            ]);
        }
    }
}
