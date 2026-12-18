<?php

declare(strict_types=1);

namespace Core\Accounting;

use JsonException;

final class ChecksumChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    public static function canonicalize(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $normalizedList = [];
            foreach ($value as $item) {
                $normalizedList[] = self::canonicalize($item);
            }

            return $normalizedList;
        }

        ksort($value);
        $normalizedMap = [];
        foreach ($value as $key => $item) {
            $normalizedMap[(string) $key] = self::canonicalize($item);
        }

        return $normalizedMap;
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function compute(
        string $previousChecksum,
        string $tenantId,
        string $stateId,
        string $status,
        array $payload
    ): string {
        $envelope = [
            'prev' => $previousChecksum,
            'tenant_id' => $tenantId,
            'state_id' => $stateId,
            'status' => $status,
            'payload' => self::canonicalize($payload),
        ];

        try {
            $encoded = json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new DomainException(
                'CHECKSUM_SERIALIZATION_FAILED',
                'Failed to serialize payload for audit checksum.',
                500,
                ['state_id' => $stateId],
                $e
            );
        }

        return hash('sha256', $encoded);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function verify(
        string $expectedChecksum,
        string $previousChecksum,
        string $tenantId,
        string $stateId,
        string $status,
        array $payload
    ): bool {
        $computed = self::compute($previousChecksum, $tenantId, $stateId, $status, $payload);

        return hash_equals($expectedChecksum, $computed);
    }

    /**
     * @param list<array{
     *     checksum: string,
     *     previous_checksum: string,
     *     tenant_id: string,
     *     state_id: string,
     *     status: string,
     *     payload: array<string, mixed>
     * }> $entries
     */
    public static function verifyChain(array $entries): bool
    {
        if ($entries === []) {
            return true;
        }

        $expectedPrev = self::GENESIS_HASH;
        foreach ($entries as $entry) {
            if (!hash_equals($expectedPrev, $entry['previous_checksum'])) {
                return false;
            }

            $valid = self::verify(
                $entry['checksum'],
                $entry['previous_checksum'],
                $entry['tenant_id'],
                $entry['state_id'],
                $entry['status'],
                $entry['payload']
            );

            if (!$valid) {
                return false;
            }

            $expectedPrev = $entry['checksum'];
        }

        return true;
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function fingerprint(array $payload): string
    {
        try {
            $encoded = json_encode(
                self::canonicalize($payload),
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            );
        } catch (JsonException $e) {
            throw new DomainException(
                'FINGERPRINT_SERIALIZATION_FAILED',
                'Failed to serialize payload for idempotency fingerprint.',
                500,
                [],
                $e
            );
        }

        return hash('sha256', $encoded);
    }
}
