<?php

declare(strict_types=1);

namespace Core\Client;

final class ClientSelfServicePaymentPortalsSchema
{
    public const SCHEMA_VERSION = 'internal.core.v1';
    public const FEATURE_ID = 'R20-F05';
    public const CANONICAL_OWNER = 'R20';
    public const EVENT_TYPE = 'com.meridian.r20.client_self_service_payment_portals.v1';
    public const EVENT_SOURCE = '/invoise_rj/core/client/r20-f05';

    /** @var list<string> */
    private const VALID_STATUSES = [
        'VERIFIED',
        'DEGRADED_FALLBACK',
        'DENIED',
        'PAYMENT_INITIATED',
        'SETTLED',
        'FAILED',
        'REVOKED',
        'CANCELLED',
    ];

    /**
     * @param array<string, mixed> $payload
     * @return array{valid: bool, errors: list<string>, normalized: array<string, mixed>}
     */
    public function validateExecutePayload(array $payload): array
    {
        $errors = [];

        $schemaVersion = $payload['schema_version'] ?? null;
        if (!is_string($schemaVersion) || $schemaVersion !== self::SCHEMA_VERSION) {
            $errors[] = sprintf('schema_version must equal "%s".', self::SCHEMA_VERSION);
        }

        $portalSessionId = $this->validateIdentifier($payload['portal_session_id'] ?? null, 'portal_session_id', $errors);
        $invoiceId = $this->validateIdentifier($payload['invoice_id'] ?? null, 'invoice_id', $errors);
        $clientId = $this->validateIdentifier($payload['client_id'] ?? null, 'client_id', $errors);

        $amount = $this->validateAmount($payload['amount'] ?? null, $errors);

        $currencyRaw = $payload['currency'] ?? null;
        $currency = '';
        if (!is_string($currencyRaw) || preg_match('/^[A-Za-z]{3}$/', trim($currencyRaw)) !== 1) {
            $errors[] = 'currency must be a 3-letter ISO-4217 code.';
        } else {
            $currency = strtoupper(trim($currencyRaw));
        }

        $paymentMethodRaw = $payload['payment_method'] ?? null;
        $paymentMethod = '';
        if (
            !is_string($paymentMethodRaw)
            || preg_match('/^[a-zA-Z0-9_-]{2,64}$/', trim($paymentMethodRaw)) !== 1
        ) {
            $errors[] = 'payment_method must be a valid non-empty payment method identifier.';
        } else {
            $paymentMethod = strtolower(trim($paymentMethodRaw));
        }

        $rules = [];
        if (array_key_exists('rules', $payload) && $payload['rules'] !== null) {
            if (!is_array($payload['rules'])) {
                $errors[] = 'rules must be an associative array when provided.';
            } else {
                $rules = $payload['rules'];
            }
        }

        $digestSha256 = $this->validateOptionalHex($payload, 'digest_sha256', 64, $errors);
        $ed25519Signature = $this->validateOptionalHex($payload, 'ed25519_signature', 128, $errors);
        $ed25519PublicKey = $this->validateOptionalHex($payload, 'ed25519_public_key', 64, $errors);

        $metadata = null;
        if (array_key_exists('metadata', $payload) && $payload['metadata'] !== null) {
            if (!is_array($payload['metadata'])) {
                $errors[] = 'metadata must be an array or null.';
            } else {
                $metadata = $payload['metadata'];
            }
        }

        $normalized = [
            'schema_version' => self::SCHEMA_VERSION,
            'portal_session_id' => $portalSessionId,
            'invoice_id' => $invoiceId,
            'client_id' => $clientId,
            'amount' => $amount,
            'currency' => $currency,
            'payment_method' => $paymentMethod,
            'rules' => $rules,
            'digest_sha256' => $digestSha256,
            'ed25519_signature' => $ed25519Signature,
            'ed25519_public_key' => $ed25519PublicKey,
            'metadata' => $metadata,
        ];

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => $normalized,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{valid: bool, errors: list<string>, normalized: array<string, mixed>}
     */
    public function validateTransitionPayload(array $payload): array
    {
        $errors = [];

        $schemaVersion = $payload['schema_version'] ?? null;
        if (!is_string($schemaVersion) || $schemaVersion !== self::SCHEMA_VERSION) {
            $errors[] = sprintf('schema_version must equal "%s".', self::SCHEMA_VERSION);
        }

        $targetStatusRaw = $payload['target_status'] ?? null;
        $targetStatus = '';
        if (!is_string($targetStatusRaw) || trim($targetStatusRaw) === '') {
            $errors[] = 'target_status must be a non-empty string.';
        } else {
            $targetStatus = strtoupper(trim($targetStatusRaw));
            if (!in_array($targetStatus, self::VALID_STATUSES, true)) {
                $errors[] = sprintf('target_status "%s" is not a recognized portal state.', $targetStatus);
            }
        }

        $expectedVersion = $payload['expected_version'] ?? null;
        if (!is_int($expectedVersion) || $expectedVersion < 1) {
            $errors[] = 'expected_version must be an integer greater than or equal to 1.';
            $expectedVersion = 0;
        }

        $reason = null;
        if (array_key_exists('reason', $payload) && $payload['reason'] !== null) {
            if (!is_string($payload['reason'])) {
                $errors[] = 'reason must be a string or null.';
            } else {
                $trimmedReason = trim($payload['reason']);
                if (strlen($trimmedReason) > 512 || preg_match('/[\r\n\0]/', $trimmedReason) === 1) {
                    $errors[] = 'reason must not exceed 512 characters or contain control characters.';
                } else {
                    $reason = $trimmedReason;
                }
            }
        }

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => $targetStatus,
                'expected_version' => $expectedVersion,
                'reason' => $reason,
            ],
        ];
    }

    /**
     * @param array<int|string, mixed> $data
     */
    public function canonicalJson(array $data): string
    {
        $sorted = $this->sortRecursive($data);

        return json_encode(
            $sorted,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }

    /**
     * @param array<string, mixed> $normalized
     */
    public function requestFingerprint(array $normalized): string
    {
        return hash('sha256', $this->canonicalJson($normalized));
    }

    /**
     * @param array<string, mixed> $dataPayload
     * @return array<string, mixed>
     */
    public function buildEventEnvelope(
        string $executionId,
        string $tenantId,
        string $correlationId,
        string $status,
        string $auditChecksum,
        int $sequence,
        array $dataPayload,
        bool $degradedFallback = false
    ): array {
        return [
            'specversion' => '1.0',
            'id' => sprintf('%s-%d', $executionId, $sequence),
            'source' => self::EVENT_SOURCE,
            'type' => self::EVENT_TYPE,
            'subject' => sprintf('%s/%s', $tenantId, $executionId),
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'datacontenttype' => 'application/json',
            'schemaversion' => self::SCHEMA_VERSION,
            'schema_version' => self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'correlation_id' => $correlationId,
            'tenant_id' => $tenantId,
            'sequence' => $sequence,
            'status' => $status,
            'audit_checksum' => $auditChecksum,
            'degraded_fallback' => $degradedFallback,
            'data' => $dataPayload,
        ];
    }

    /**
     * @param list<string> $errors
     */
    private function validateIdentifier(mixed $value, string $field, array &$errors): string
    {
        if (!is_string($value)) {
            $errors[] = sprintf('%s must be a non-empty string.', $field);

            return '';
        }

        $trimmed = trim($value);
        if ($trimmed === '' || strlen($trimmed) > 128 || preg_match('/[\r\n\0]/', $trimmed) === 1) {
            $errors[] = sprintf('%s must be 1-128 characters without control characters.', $field);

            return '';
        }

        return $trimmed;
    }

    /**
     * @param list<string> $errors
     */
    private function validateAmount(mixed $value, array &$errors): string
    {
        $numeric = null;
        if (is_int($value)) {
            $numeric = sprintf('%d.00', $value);
        } elseif (is_float($value) && is_finite($value)) {
            $numeric = sprintf('%.2F', $value);
        } elseif (is_string($value)) {
            $trimmed = trim($value);
            if (preg_match('/^\d+(\.\d{1,4})?$/', $trimmed) === 1) {
                $numeric = $trimmed;
            }
        }

        if ($numeric === null || preg_match('/^\d+(\.\d{1,4})?$/', $numeric) !== 1 || !is_numeric($numeric)) {
            $errors[] = 'amount must be a positive decimal value with up to 4 decimal places.';

            return '0.00';
        }

        if (bccomp($numeric, '0', 4) <= 0) {
            $errors[] = 'amount must be strictly greater than zero.';

            return '0.00';
        }

        return bcadd($numeric, '0', 2);
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $errors
     */
    private function validateOptionalHex(
        array $payload,
        string $field,
        int $expectedLength,
        array &$errors
    ): ?string {
        if (!array_key_exists($field, $payload) || $payload[$field] === null) {
            return null;
        }

        $value = $payload[$field];
        if (!is_string($value)) {
            $errors[] = sprintf('%s must be a %d-character hex string or null.', $field, $expectedLength);

            return null;
        }

        $trimmed = strtolower(trim($value));
        if (strlen($trimmed) !== $expectedLength || preg_match('/^[a-f0-9]+$/', $trimmed) !== 1) {
            $errors[] = sprintf('%s must be a valid %d-character hex string.', $field, $expectedLength);

            return null;
        }

        return $trimmed;
    }

    /**
     * @param array<int|string, mixed> $data
     * @return array<int|string, mixed>
     */
    private function sortRecursive(array $data): array
    {
        if (!array_is_list($data)) {
            ksort($data, SORT_STRING);
        }

        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = $this->sortRecursive($value);
            }
        }

        return $data;
    }
}
