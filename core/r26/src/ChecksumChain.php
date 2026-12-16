<?php

declare(strict_types=1);

namespace Core\R26;

class ChecksumChain
{
    public const GENESIS_CHECKSUM = '0000000000000000000000000000000000000000000000000000000000000000';

    /**
     * @param array<string, mixed> $payload
     */
    public function compute(
        string $previousChecksum,
        string $tenantId,
        string $idempotencyKey,
        string $status,
        array $payload
    ): string {
        $canonicalPayload = $this->canonicalize($payload);
        $encodedPayload = json_encode(
            $canonicalPayload,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        $material = implode('|', [
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            $status,
            $encodedPayload,
        ]);

        return hash('sha256', $material);
    }

    /**
     * @param array<int, array<string, mixed>> $checkpoints
     */
    public function verifyChain(array $checkpoints, string $tenantId, string $idempotencyKey): bool
    {
        $expectedPrevious = self::GENESIS_CHECKSUM;

        foreach ($checkpoints as $checkpoint) {
            

            $status = $checkpoint['status'] ?? null;
            $checksum = $checkpoint['checksum'] ?? null;
            if (!is_string($status) || $status === '' || !is_string($checksum) || $checksum === '') {
                return false;
            }

            if (array_key_exists('previous_checksum', $checkpoint)) {
                if (
                    !is_string($checkpoint['previous_checksum'])
                    || !hash_equals($expectedPrevious, $checkpoint['previous_checksum'])
                ) {
                    return false;
                }
            }

            $payload = $checkpoint['payload'] ?? [];
            if (!is_array($payload)) {
                return false;
            }

            $computed = $this->compute($expectedPrevious, $tenantId, $idempotencyKey, $status, $payload);
            if (!hash_equals($computed, $checksum)) {
                return false;
            }

            $expectedPrevious = $computed;
        }

        return true;
    }

    private function canonicalize(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $normalizedList = [];
            foreach ($value as $item) {
                $normalizedList[] = $this->canonicalize($item);
            }

            return $normalizedList;
        }

        $normalizedMap = [];
        foreach ($value as $key => $item) {
            $normalizedMap[(string) $key] = $this->canonicalize($item);
        }
        ksort($normalizedMap, SORT_STRING);

        return $normalizedMap;
    }
}
