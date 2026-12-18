<?php

declare(strict_types=1);

namespace Core\Accounting;

final class TenantAuthorizer
{
    public const SCOPE_READ = 'r20:f08:read';

    public const SCOPE_EXECUTE = 'r20:f08:execute';

    public const TENANT_ID_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/';

    public const IDEMPOTENCY_KEY_PATTERN = '/^[a-zA-Z0-9._:-]{1,128}$/';

    public function validateTenantId(?string $tenantId): string
    {
        $normalized = trim((string) $tenantId);
        if ($normalized === '' || preg_match(self::TENANT_ID_PATTERN, $normalized) !== 1) {
            throw DomainException::badRequest(
                'INVALID_TENANT_ID',
                'Missing or invalid X-Tenant-Id header.',
                ['header' => 'X-Tenant-Id']
            );
        }

        return $normalized;
    }

    public function assertIdempotencyKey(?string $idempotencyKey): string
    {
        $normalized = trim((string) $idempotencyKey);
        if ($normalized === '' || preg_match(self::IDEMPOTENCY_KEY_PATTERN, $normalized) !== 1) {
            throw DomainException::badRequest(
                'MISSING_IDEMPOTENCY_KEY',
                'Missing or invalid Idempotency-Key header.',
                ['header' => 'Idempotency-Key']
            );
        }

        return $normalized;
    }

    /**
     * @return list<string>
     */
    public function parseScopes(?string $rawScopes): array
    {
        $trimmed = trim((string) $rawScopes);
        if ($trimmed === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', $trimmed);
        if ($parts === false) {
            return [];
        }

        $scopes = [];
        foreach ($parts as $part) {
            $scope = trim($part);
            if ($scope !== '' && !in_array($scope, $scopes, true)) {
                $scopes[] = $scope;
            }
        }

        return $scopes;
    }

    /**
     * @param list<string> $scopes
     */
    public function assertScope(array $scopes, string $requiredScope): void
    {
        if (!in_array($requiredScope, $scopes, true)) {
            throw DomainException::forbidden(
                'INSUFFICIENT_SCOPE',
                sprintf('Missing required scope "%s".', $requiredScope),
                ['required_scope' => $requiredScope]
            );
        }
    }

    public function assertTenantOwnership(string $requestTenantId, string $resourceTenantId): void
    {
        if (!hash_equals($resourceTenantId, $requestTenantId)) {
            throw DomainException::forbidden(
                'CROSS_TENANT_ACCESS_DENIED',
                'Access to another tenant resource is forbidden.',
                ['tenant_id' => $requestTenantId]
            );
        }
    }
}
