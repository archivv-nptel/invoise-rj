<?php

declare(strict_types=1);

namespace Integrations\N8n;

use JsonException;

final class ChecksumChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * @param array<string, mixed> $payload
     */
    public static function canonicalize(array $payload): string
    {
        $normalized = self::sortRecursive($payload);

        try {
            return json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw DomainException::validation('Unable to canonicalize payload for checksum computation.', [
                'reason' => $exception->getMessage(),
            ]);
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function payloadHash(array $payload): string
    {
        return hash('sha256', self::canonicalize($payload));
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function compute(
        ?string $previousChecksum,
        string $tenantId,
        string $recordId,
        array $payload
    ): string {
        $prev = ($previousChecksum !== null && $previousChecksum !== '')
            ? $previousChecksum
            : self::GENESIS_HASH;

        $material = implode('|', [
            $prev,
            $tenantId,
            $recordId,
            self::canonicalize($payload),
        ]);

        return hash('sha256', $material);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function verify(
        string $expectedChecksum,
        ?string $previousChecksum,
        string $tenantId,
        string $recordId,
        array $payload
    ): bool {
        $computed = self::compute($previousChecksum, $tenantId, $recordId, $payload);

        return hash_equals($expectedChecksum, $computed);
    }

    /**
     * @param array<mixed> $data
     * @return array<mixed>
     */
    private static function sortRecursive(array $data): array
    {
        if (! array_is_list($data)) {
            ksort($data);
        }

        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = self::sortRecursive($value);
            }
        }

        return $data;
    }
}
