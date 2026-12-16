<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

use JsonException;

final class ChecksumChain
{
    public const GENESIS = '0000000000000000000000000000000000000000000000000000000000000000';

    public function canonicalize(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $list = [];
            foreach ($value as $item) {
                $list[] = $this->canonicalize($item);
            }

            return $list;
        }

        ksort($value, SORT_STRING);
        $normalized = [];
        foreach ($value as $key => $item) {
            $normalized[(string) $key] = $this->canonicalize($item);
        }

        return $normalized;
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function compute(string $previousChecksum, array $payload): string
    {
        $canonical = $this->canonicalize($payload);

        try {
            $encoded = json_encode(
                $canonical,
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION | JSON_THROW_ON_ERROR
            );
        } catch (JsonException $e) {
            throw DomainException::validation('Unable to serialize checksum payload.', [
                'reason' => $e->getMessage(),
            ]);
        }

        return hash('sha256', $previousChecksum . '|' . $encoded);
    }

    /**
     * @param list<array{previous_checksum: string, payload: array<string, mixed>, checksum: string}> $entries
     */
    public function verifyChain(array $entries): bool
    {
        $expectedPrevious = self::GENESIS;

        foreach ($entries as $entry) {
            if (!hash_equals($expectedPrevious, $entry['previous_checksum'])) {
                return false;
            }

            $computed = $this->compute($entry['previous_checksum'], $entry['payload']);
            if (!hash_equals($computed, $entry['checksum'])) {
                return false;
            }

            $expectedPrevious = $entry['checksum'];
        }

        return true;
    }
}
