<?php

declare(strict_types=1);

namespace CiSuite\Quality;

use JsonException;

final class ChecksumChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * @param array<int|string, mixed> $data
     */
    public function canonicalJson(array $data): string
    {
        $normalized = $this->normalizeValue($data);

        try {
            return json_encode(
                $normalized,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR
            );
        } catch (JsonException $e) {
            throw DomainException::validation('Unable to serialize payload for audit checksum.', [
                'reason' => $e->getMessage(),
            ]);
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function compute(array $payload, ?string $previousChecksum = null): string
    {
        $anchor = ($previousChecksum !== null && $previousChecksum !== '')
            ? $previousChecksum
            : self::GENESIS_HASH;

        return hash('sha256', $anchor . '|' . $this->canonicalJson($payload));
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function verify(array $payload, string $expectedChecksum, ?string $previousChecksum = null): bool
    {
        if (strlen($expectedChecksum) !== 64) {
            return false;
        }

        $computed = $this->compute($payload, $previousChecksum);

        return hash_equals($expectedChecksum, $computed);
    }

    /**
     * @param list<array{payload: array<string, mixed>, audit_checksum: string}> $entries
     */
    public function verifyChain(array $entries): bool
    {
        $previous = self::GENESIS_HASH;

        foreach ($entries as $entry) {
            if (!$this->verify($entry['payload'], $entry['audit_checksum'], $previous)) {
                return false;
            }
            $previous = $entry['audit_checksum'];
        }

        return true;
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private function normalizeValue(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $result = [];
            foreach ($value as $item) {
                $result[] = $this->normalizeValue($item);
            }

            return $result;
        }

        ksort($value);
        $sorted = [];
        foreach ($value as $key => $item) {
            $sorted[(string) $key] = $this->normalizeValue($item);
        }

        return $sorted;
    }
}
