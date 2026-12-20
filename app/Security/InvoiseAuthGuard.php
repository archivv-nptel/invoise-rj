<?php

declare(strict_types=1);

namespace App\Security;

use App\Models\InvoiseApiKey;
use Closure;
use Illuminate\Http\Request;

/**
 * Centralized fail-closed server-side authentication, tenant isolation, and RBAC guard.
 *
 * Strictly extracts credentials from:
 *   1. X-API-TOKEN header or Authorization: Bearer <token> -> SHA-256 lookup in invoise_api_keys DB table.
 *   2. Optional verified server-side session resolver callback (e.g., Laravel session/Sanctum).
 *
 * NEVER trusts raw spoofable headers (x-tenant-id, x-actor-id, x-actor-roles, x-actor-permissions)
 * to establish identity or roles. If x-tenant-id or body tenant_id is supplied, it MUST match
 * the authenticated principal's tenant_id or fail closed with 403.
 */
final class InvoiseAuthGuard
{
    /** @var Closure(string): ?AuthenticatedPrincipal */
    private Closure $apiKeyLookup;

    /** @var ?Closure(Request): ?AuthenticatedPrincipal */
    private ?Closure $sessionLookup;

    /**
     * @param  ?Closure(string): ?AuthenticatedPrincipal  $apiKeyLookup
     * @param  ?Closure(Request): ?AuthenticatedPrincipal  $sessionLookup
     */
    public function __construct(?Closure $apiKeyLookup = null, ?Closure $sessionLookup = null)
    {
        $this->apiKeyLookup = $apiKeyLookup ?? self::defaultDatabaseKeyLookup();
        $this->sessionLookup = $sessionLookup;
    }

    /**
     * @param  array<int, string>  $requiredRoles
     */
    public function authenticate(
        Request $request,
        array $requiredRoles = [],
        ?string $requestedTenantId = null,
    ): AuthResult {
        $principal = null;
        $rawToken = $this->extractToken($request);

        if ($rawToken !== null) {
            $tokenHash = InvoiseCrypto::sha256Hex($rawToken);
            $principal = ($this->apiKeyLookup)($tokenHash);
        } elseif ($this->sessionLookup !== null) {
            $principal = ($this->sessionLookup)($request);
        }

        if ($principal === null) {
            return AuthResult::deny(
                401,
                'UNAUTHENTICATED',
                'Valid API token or verified session is required.'
            );
        }

        $headerTenant = $request->headers->get('X-Tenant-Id');
        if (is_string($headerTenant) && trim($headerTenant) !== '' && trim($headerTenant) !== $principal->tenantId) {
            return AuthResult::deny(
                403,
                'TENANT_HEADER_MISMATCH',
                'Requested tenant header does not match authenticated tenant scope.'
            );
        }

        if ($requestedTenantId !== null && trim($requestedTenantId) !== '' && trim($requestedTenantId) !== $principal->tenantId) {
            return AuthResult::deny(
                403,
                'TENANT_MISMATCH',
                'Cross-tenant access denied.'
            );
        }

        if ($principal->roles === [] || ($requiredRoles !== [] && ! $principal->hasAnyRole($requiredRoles))) {
            return AuthResult::deny(
                403,
                'FORBIDDEN_ROLE',
                'Authenticated principal lacks required role for this operation.'
            );
        }

        return AuthResult::allow($principal);
    }

    private function extractToken(Request $request): ?string
    {
        $apiToken = $request->headers->get('X-API-TOKEN');
        if (is_string($apiToken) && trim($apiToken) !== '') {
            return trim($apiToken);
        }

        $authHeader = $request->headers->get('Authorization');
        if (is_string($authHeader) && preg_match('/^Bearer\s+(.+)$/i', trim($authHeader), $matches) === 1) {
            $token = trim($matches[1]);

            return $token !== '' ? $token : null;
        }

        return null;
    }

    /**
     * Default live Eloquent database lookup against invoise_api_keys by SHA-256 token_hash.
     *
     * @return Closure(string): ?AuthenticatedPrincipal
     */
    private static function defaultDatabaseKeyLookup(): Closure
    {
        return static function (string $tokenHash): ?AuthenticatedPrincipal {
            /** @var ?InvoiseApiKey $record */
            $record = InvoiseApiKey::query()
                ->where('token_hash', $tokenHash)
                ->where('is_revoked', false)
                ->first();

            if ($record === null) {
                return null;
            }

            if ($record->expires_at !== null && $record->expires_at->isPast()) {
                return null;
            }

            $rawRoles = $record->roles_json;
            $roles = array_values(array_filter(
                $rawRoles,
                static fn (string $r): bool => trim($r) !== ''
            ));

            return new AuthenticatedPrincipal(
                tenantId: (string) $record->tenant_id,
                actorId: (string) $record->actor_id,
                roles: $roles,
                authMethod: 'api_key',
                credentialId: (string) $record->id,
            );
        };
    }
}
