<?php

declare(strict_types=1);

namespace Api\Mcp;

final class ChecksumChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * @param array<mixed> $data
     */
    public static function canonicalize(array $data): string
    {
        $normalized = self::sortRecursive($data);
        $encoded = json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if ($encoded === false) {
            throw DomainException::badRequest(
                'CANONICALIZATION_FAILED',
                'Unable to encode payload to canonical JSON.'
            );
        }

        return $encoded;
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function compute(array $payload, ?string $previousChecksum = null): string
    {
        $prev = ($previousChecksum !== null && $previousChecksum !== '')
            ? $previousChecksum
            : self::GENESIS_HASH;

        return hash('sha256', $prev . '|' . self::canonicalize($payload));
    }

    /**
     * @param array<string, mixed> $payload
     */
    public static function verify(
        array $payload,
        string $expectedChecksum,
        ?string $previousChecksum = null
    ): bool {
        return hash_equals(self::compute($payload, $previousChecksum), $expectedChecksum);
    }

    /**
     * @param list<array{payload: array<string, mixed>, audit_checksum: string}> $entries
     */
    public static function verifyChain(array $entries): bool
    {
        $previous = self::GENESIS_HASH;

        foreach ($entries as $entry) {
            if (!self::verify($entry['payload'], $entry['audit_checksum'], $previous)) {
                return false;
            }
            $previous = $entry['audit_checksum'];
        }

        return true;
    }

    /**
     * @param array<mixed> $data
     * @return array<mixed>
     */
    private static function sortRecursive(array $data): array
    {
        if (array_is_list($data)) {
            $result = [];
            foreach ($data as $item) {
                $result[] = is_array($item) ? self::sortRecursive($item) : $item;
            }

            return $result;
        }

        ksort($data);
        $result = [];
        foreach ($data as $key => $value) {
            $result[$key] = is_array($value) ? self::sortRecursive($value) : $value;
        }

        return $result;
    }
}
