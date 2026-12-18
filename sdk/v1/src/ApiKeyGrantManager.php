<?php

declare(strict_types=1);

namespace Sdk\V1;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;

final class ApiKeyGrantManager
{
    public const AUTH_VALIDATION_SLA_MS = 15.0;

    public const DEFAULT_KEY_PREFIX = 'inv_v1';

    public const DEFAULT_TTL_SECONDS = 2592000;

    public const MIN_TTL_SECONDS = 60;

    public const MAX_TTL_SECONDS = 31536000;

    public const STATUS_ACTIVE = 'active';

    public const STATUS_REVOKED = 'revoked';

    public const STATUS_EXPIRED = 'expired';

    /** @var list<string> */
    public const ALLOWED_GRANT_SCOPES = [
        'r20:f16:read',
        'r20:f16:execute',
        'sdk:v1:invoices:read',
        'sdk:v1:invoices:write',
        'sdk:v1:payments:read',
        'sdk:v1:payments:write',
        'sdk:v1:clients:read',
        'sdk:v1:clients:write',
        'sdk:v1:webhooks:read',
        'sdk:v1:grpc:invoke',
    ];

    private string $keyPrefix;

    private string $pepper;

    private int $defaultTtlSeconds;

    public function __construct(
        string $keyPrefix = self::DEFAULT_KEY_PREFIX,
        string $pepper = 'r20-f16-default-key-pepper',
        int $defaultTtlSeconds = self::DEFAULT_TTL_SECONDS
    ) {
        $trimmedPrefix = trim($keyPrefix);
        $this->keyPrefix = $trimmedPrefix !== '' ? $trimmedPrefix : self::DEFAULT_KEY_PREFIX;
        $trimmedPepper = trim($pepper);
        $this->pepper = $trimmedPepper !== '' ? $trimmedPepper : 'r20-f16-default-key-pepper';
        $this->defaultTtlSeconds = max(self::MIN_TTL_SECONDS, min(self::MAX_TTL_SECONDS, $defaultTtlSeconds));
    }

    /**
     * @param list<string> $scopes
     * @return list<string>
     */
    public function normalizeAndValidateScopes(array $scopes): array
    {
        $normalized = [];
        foreach ($scopes as $scope) {
            $trimmed = trim($scope);
            if ($trimmed === '') {
                continue;
            }

            if (! in_array($trimmed, self::ALLOWED_GRANT_SCOPES, true)) {
                throw DomainException::validation(
                    sprintf('Unsupported API key grant scope: %s.', $trimmed),
                    [
                        'invalid_scope' => $trimmed,
                        'allowed_scopes' => self::ALLOWED_GRANT_SCOPES,
                    ],
                    'INVALID_GRANT_SCOPE'
                );
            }

            if (! in_array($trimmed, $normalized, true)) {
                $normalized[] = $trimmed;
            }
        }

        if ($normalized === []) {
            throw DomainException::validation('At least one valid grant scope is required.', [
                'allowed_scopes' => self::ALLOWED_GRANT_SCOPES,
            ], 'GRANT_SCOPES_REQUIRED');
        }

        sort($normalized);

        return $normalized;
    }

    public function hashApiKey(string $plainApiKey): string
    {
        return hash_hmac('sha256', $plainApiKey, $this->pepper);
    }

    /**
     * @param list<string> $scopes
     * @return array{
     *     grant_id: string,
     *     tenant_id: string,
     *     client_name: string,
     *     key_prefix: string,
     *     plain_api_key: string,
     *     api_key_hash: string,
     *     hash_algorithm: string,
     *     scopes: list<string>,
     *     status: string,
     *     issued_at: string,
     *     expires_at: string,
     *     ttl_seconds: int,
     *     auth_validation_ms: float,
     *     sla_met: bool
     * }
     */
    public function issueGrant(
        string $grantId,
        string $tenantId,
        string $clientName,
        array $scopes,
        ?int $ttlSeconds = null,
        ?DateTimeImmutable $now = null
    ): array {
        $startedAt = hrtime(true);

        $validatedScopes = $this->normalizeAndValidateScopes($scopes);
        $ttl = $ttlSeconds ?? $this->defaultTtlSeconds;
        if ($ttl < self::MIN_TTL_SECONDS || $ttl > self::MAX_TTL_SECONDS) {
            throw DomainException::validation('ttl_seconds must be between 60 and 31536000 seconds.', [
                'min_ttl_seconds' => self::MIN_TTL_SECONDS,
                'max_ttl_seconds' => self::MAX_TTL_SECONDS,
            ], 'INVALID_GRANT_TTL');
        }

        $issuedAt = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $expiresAt = $issuedAt->add(new DateInterval('PT' . $ttl . 'S'));

        $publicSegment = bin2hex(random_bytes(4));
        $secretSegment = bin2hex(random_bytes(24));
        $prefix = $this->keyPrefix . '_' . $publicSegment;
        $plainApiKey = $prefix . '.' . $secretSegment;
        $apiKeyHash = $this->hashApiKey($plainApiKey);

        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'grant_id' => $grantId,
            'tenant_id' => $tenantId,
            'client_name' => $clientName,
            'key_prefix' => $prefix,
            'plain_api_key' => $plainApiKey,
            'api_key_hash' => $apiKeyHash,
            'hash_algorithm' => 'HMAC-SHA256',
            'scopes' => $validatedScopes,
            'status' => self::STATUS_ACTIVE,
            'issued_at' => $issuedAt->format('Y-m-d\TH:i:s.u\Z'),
            'expires_at' => $expiresAt->format('Y-m-d\TH:i:s.u\Z'),
            'ttl_seconds' => $ttl,
            'auth_validation_ms' => $elapsedMs,
            'sla_met' => $elapsedMs < self::AUTH_VALIDATION_SLA_MS,
        ];
    }

    /**
     * @param array<string, mixed> $storedGrant
     * @return array{
     *     valid: bool,
     *     reason: string,
     *     auth_validation_ms: float,
     *     sla_met: bool,
     *     prefix_matched: bool,
     *     hash_matched: bool,
     *     not_expired: bool,
     *     scope_matched: bool
     * }
     */
    public function verifyGrant(
        string $presentedApiKey,
        array $storedGrant,
        ?string $requiredScope = null,
        ?DateTimeImmutable $now = null
    ): array {
        $startedAt = hrtime(true);

        $status = isset($storedGrant['status']) && is_string($storedGrant['status']) ? $storedGrant['status'] : self::STATUS_REVOKED;
        $storedPrefix = isset($storedGrant['key_prefix']) && is_string($storedGrant['key_prefix']) ? $storedGrant['key_prefix'] : '';
        $storedHash = isset($storedGrant['api_key_hash']) && is_string($storedGrant['api_key_hash']) ? $storedGrant['api_key_hash'] : '';
        $expiresAtRaw = isset($storedGrant['expires_at']) && is_string($storedGrant['expires_at']) ? $storedGrant['expires_at'] : '';

        $grantedScopes = [];
        if (isset($storedGrant['scopes']) && is_array($storedGrant['scopes'])) {
            foreach ($storedGrant['scopes'] as $scope) {
                if (is_string($scope) && trim($scope) !== '') {
                    $grantedScopes[] = trim($scope);
                }
            }
        }

        $prefixMatched = $storedPrefix !== '' && str_starts_with($presentedApiKey, $storedPrefix . '.');
        $computedHash = $this->hashApiKey($presentedApiKey);
        $hashMatched = $storedHash !== '' && hash_equals($storedHash, $computedHash);

        $referenceNow = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $notExpired = false;
        if ($expiresAtRaw !== '') {
            try {
                $expiresAt = new DateTimeImmutable($expiresAtRaw, new DateTimeZone('UTC'));
                $notExpired = $referenceNow < $expiresAt;
            } catch (\Exception) {
                $notExpired = false;
            }
        }

        $scopeMatched = $requiredScope === null || in_array($requiredScope, $grantedScopes, true);

        $reason = 'ok';
        $valid = true;
        if ($status !== self::STATUS_ACTIVE) {
            $valid = false;
            $reason = 'grant_not_active';
        } elseif (! $prefixMatched || ! $hashMatched) {
            $valid = false;
            $reason = 'invalid_api_key';
        } elseif (! $notExpired) {
            $valid = false;
            $reason = 'grant_expired';
        } elseif (! $scopeMatched) {
            $valid = false;
            $reason = 'insufficient_grant_scope';
        }

        $elapsedMs = round((hrtime(true) - $startedAt) / 1_000_000, 3);

        return [
            'valid' => $valid,
            'reason' => $reason,
            'auth_validation_ms' => $elapsedMs,
            'sla_met' => $elapsedMs < self::AUTH_VALIDATION_SLA_MS,
            'prefix_matched' => $prefixMatched,
            'hash_matched' => $hashMatched,
            'not_expired' => $notExpired,
            'scope_matched' => $scopeMatched,
        ];
    }
}
