<?php

declare(strict_types=1);

namespace Ai\Router;

use JsonException;

final class ChecksumChain
{
    public const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * Recursively canonicalizes arrays by sorting associative keys while preserving list order.
     */
    public function canonicalize(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $result = [];
            foreach ($value as $item) {
                $result[] = $this->canonicalize($item);
            }

            return $result;
        }

        ksort($value);
        $result = [];
        foreach ($value as $key => $item) {
            $result[(string) $key] = $this->canonicalize($item);
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function canonicalJson(array $payload): string
    {
        $canonical = $this->canonicalize($payload);

        try {
            return json_encode(
                $canonical,
                JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION
            );
        } catch (JsonException $e) {
            throw new DomainException(
                'Failed to serialize canonical JSON payload.',
                'CHECKSUM_SERIALIZATION_ERROR',
                500,
                ['reason' => $e->getMessage()],
                $e
            );
        }
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function hashPayload(array $payload): string
    {
        return hash('sha256', $this->canonicalJson($payload));
    }

    /**
     * Computes a SHA-256 chain checksum linked to the previous checksum (or GENESIS_HASH).
     *
     * @param array<string, mixed> $payload
     */
    public function computeChainChecksum(array $payload, ?string $previousChecksum = null): string
    {
        $prev = ($previousChecksum !== null && $previousChecksum !== '')
            ? $previousChecksum
            : self::GENESIS_HASH;

        return hash('sha256', $prev . ':' . $this->canonicalJson($payload));
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function verifyChainChecksum(
        array $payload,
        string $expectedChecksum,
        ?string $previousChecksum = null
    ): bool {
        $computed = $this->computeChainChecksum($payload, $previousChecksum);

        return hash_equals($expectedChecksum, $computed);
    }

    /**
     * Verifies an ordered list of chain links.
     *
     * @param list<array{payload: array<string, mixed>, checksum: string}> $entries
     */
    public function verifySequence(array $entries, ?string $initialChecksum = null): bool
    {
        $previous = $initialChecksum;

        foreach ($entries as $entry) {
            if (!$this->verifyChainChecksum($entry['payload'], $entry['checksum'], $previous)) {
                return false;
            }
            $previous = $entry['checksum'];
        }

        return true;
    }
}
