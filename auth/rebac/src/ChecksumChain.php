<?php

declare(strict_types=1);

namespace Auth\Rebac;

final class ChecksumChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * Produce a deterministic canonical JSON representation of a payload.
     *
     * @param array<string, mixed> $payload
     */
    public static function canonicalize(array $payload): string
    {
        $normalized = self::sortRecursive($payload);
        $encoded = json_encode($normalized, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        if (!is_string($encoded)) {
            throw DomainException::validation('Unable to canonicalize audit payload.');
        }

        return $encoded;
    }

    /**
     * Compute a SHA-256 audit checksum chained from the previous checksum.
     *
     * @param array<string, mixed> $payload
     */
    public static function compute(array $payload, string $previousHash = self::GENESIS_HASH): string
    {
        $canonical = self::canonicalize($payload);

        return hash('sha256', $previousHash . '|' . $canonical);
    }

    /**
     * Verify a single payload against an expected SHA-256 checksum.
     *
     * @param array<string, mixed> $payload
     */
    public static function verify(
        array $payload,
        string $expectedHash,
        string $previousHash = self::GENESIS_HASH,
    ): bool {
        $computed = self::compute($payload, $previousHash);

        return hash_equals($computed, $expectedHash);
    }

    /**
     * Verify an ordered sequence of chained audit entries.
     *
     * @param list<array{payload: array<string, mixed>, checksum: string}> $entries
     */
    public static function verifyChain(array $entries, string $genesisHash = self::GENESIS_HASH): bool
    {
        $previous = $genesisHash;

        foreach ($entries as $entry) {
            if (!self::verify($entry['payload'], $entry['checksum'], $previous)) {
                return false;
            }

            $previous = $entry['checksum'];
        }

        return true;
    }

    /**
     * Recursively sort associative array keys while preserving list ordering.
     *
     * @param array<mixed> $value
     * @return array<mixed>
     */
    private static function sortRecursive(array $value): array
    {
        if (array_is_list($value)) {
            $result = [];
            foreach ($value as $item) {
                $result[] = is_array($item) ? self::sortRecursive($item) : $item;
            }

            return $result;
        }

        ksort($value);
        foreach ($value as $key => $item) {
            if (is_array($item)) {
                $value[$key] = self::sortRecursive($item);
            }
        }

        return $value;
    }
}
