<?php

declare(strict_types=1);

namespace Api\Mcp;

final class CapabilityTokenVerifier
{
    public const SCOPE_READ = 'r20:f12:read';
    public const SCOPE_EXECUTE = 'r20:f12:execute';
    public const SCOPE_APPROVE = 'r20:f12:approve';
    public const ISSUER = 'r22-capability-authority';

    private string $signingSecret;

    public function __construct(?string $signingSecret = null)
    {
        $secret = $signingSecret !== null ? trim($signingSecret) : '';
        $this->signingSecret = $secret !== '' ? $secret : 'r22-default-capability-signing-secret';
    }

    public function assertValidTenantId(string $tenantId): string
    {
        $trimmed = trim($tenantId);
        if ($trimmed === '' || preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$/', $trimmed) !== 1) {
            throw DomainException::badRequest(
                'INVALID_TENANT_ID',
                'Header X-Tenant-Id is missing or contains invalid characters.'
            );
        }

        return $trimmed;
    }

    /**
     * @return list<string>
     */
    public function parseScopes(?string $rawHeader): array
    {
        if ($rawHeader === null || trim($rawHeader) === '') {
            return [];
        }

        $parts = preg_split('/[\s,]+/', trim($rawHeader));
        if ($parts === false) {
            return [];
        }

        $scopes = [];
        foreach ($parts as $part) {
            if ($part !== '' && !in_array($part, $scopes, true)) {
                $scopes[] = $part;
            }
        }

        return $scopes;
    }

    /**
     * @param list<string> $grantedScopes
     */
    public function assertHasScope(array $grantedScopes, string $requiredScope): void
    {
        if (!in_array($requiredScope, $grantedScopes, true)) {
            throw DomainException::forbidden(
                'FORBIDDEN_SCOPE',
                sprintf('Missing required RBAC scope: %s.', $requiredScope),
                ['required_scope' => $requiredScope, 'granted_scopes' => $grantedScopes]
            );
        }
    }

    /**
     * @param list<string> $tools
     * @param list<string> $scopes
     */
    public function issueToken(
        string $tenantId,
        array $tools,
        array $scopes,
        int $ttlSeconds = 300,
        ?int $nowTimestamp = null,
        ?string $tokenId = null
    ): string {
        $validTenant = $this->assertValidTenantId($tenantId);
        $now = $nowTimestamp ?? time();
        $claims = [
            'iss' => self::ISSUER,
            'tid' => $validTenant,
            'tools' => $tools,
            'scopes' => $scopes,
            'iat' => $now,
            'exp' => $now + max(1, $ttlSeconds),
            'jti' => $tokenId ?? bin2hex(random_bytes(12)),
        ];

        $payloadJson = json_encode($claims, JSON_UNESCAPED_SLASHES);
        if ($payloadJson === false) {
            throw DomainException::badRequest('TOKEN_ENCODE_FAILED', 'Failed to encode capability token.');
        }

        $payloadB64 = self::base64UrlEncode($payloadJson);
        $signature = hash_hmac('sha256', $payloadB64, $this->signingSecret, true);

        return $payloadB64 . '.' . self::base64UrlEncode($signature);
    }

    /**
     * @param list<string> $requiredScopes
     * @return array<string, mixed>
     */
    public function verifyToken(
        string $token,
        string $expectedTenantId,
        string $toolName,
        array $requiredScopes = [],
        ?int $nowTimestamp = null
    ): array {
        $parts = explode('.', trim($token));
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            throw DomainException::forbidden('INVALID_CAPABILITY_TOKEN', 'Malformed R22 capability token.');
        }

        [$payloadB64, $sigB64] = $parts;
        $expectedSig = self::base64UrlEncode(
            hash_hmac('sha256', $payloadB64, $this->signingSecret, true)
        );

        if (!hash_equals($expectedSig, $sigB64)) {
            throw DomainException::forbidden(
                'INVALID_CAPABILITY_SIGNATURE',
                'R22 capability token signature verification failed.'
            );
        }

        $decodedJson = self::base64UrlDecode($payloadB64);
        if ($decodedJson === null) {
            throw DomainException::forbidden('INVALID_CAPABILITY_TOKEN', 'Capability token payload is not valid base64url.');
        }

        $claims = json_decode($decodedJson, true);
        if (!is_array($claims)) {
            throw DomainException::forbidden('INVALID_CAPABILITY_TOKEN', 'Capability token payload is not valid JSON.');
        }

        $iss = isset($claims['iss']) && is_string($claims['iss']) ? $claims['iss'] : '';
        if ($iss !== self::ISSUER) {
            throw DomainException::forbidden('INVALID_CAPABILITY_ISSUER', 'Untrusted R22 capability token issuer.');
        }

        $now = $nowTimestamp ?? time();
        $exp = isset($claims['exp']) && is_int($claims['exp']) ? $claims['exp'] : 0;
        if ($exp < $now) {
            throw DomainException::forbidden('CAPABILITY_TOKEN_EXPIRED', 'R22 capability token has expired.');
        }

        $tokenTenant = isset($claims['tid']) && is_string($claims['tid']) ? $claims['tid'] : '';
        if ($tokenTenant !== $expectedTenantId) {
            throw DomainException::forbidden(
                'CAPABILITY_TENANT_MISMATCH',
                'R22 capability token tenant binding does not match request tenant.'
            );
        }

        $allowedTools = isset($claims['tools']) && is_array($claims['tools']) ? $claims['tools'] : [];
        if (!in_array($toolName, $allowedTools, true) && !in_array('*', $allowedTools, true)) {
            throw DomainException::forbidden(
                'CAPABILITY_TOOL_DENIED',
                sprintf('R22 capability token does not authorize tool %s.', $toolName)
            );
        }

        $tokenScopes = isset($claims['scopes']) && is_array($claims['scopes']) ? $claims['scopes'] : [];
        foreach ($requiredScopes as $scope) {
            if (!in_array($scope, $tokenScopes, true)) {
                throw DomainException::forbidden(
                    'CAPABILITY_SCOPE_DENIED',
                    sprintf('R22 capability token is missing scope %s.', $scope)
                );
            }
        }

        return $claims;
    }

    private static function base64UrlEncode(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $encoded): ?string
    {
        $remainder = strlen($encoded) % 4;
        if ($remainder > 0) {
            $encoded .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(strtr($encoded, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
