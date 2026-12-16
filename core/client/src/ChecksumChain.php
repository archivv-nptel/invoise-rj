<?php

declare(strict_types=1);

namespace Core\Client;

final class ChecksumChain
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
        $canonicalPayload = $this->canonicalJson($payload);
        $material = implode('|', [
            $previousChecksum,
            $tenantId,
            $idempotencyKey,
            $status,
            $canonicalPayload,
        ]);

        return hash('sha256', $material);
    }

    /**
     * @param list<array<string, mixed>> $checkpoints
     */
    public function verifyChain(
        array $checkpoints,
        string $tenantId,
        string $idempotencyKey
    ): bool {
        if ($checkpoints === []) {
            return false;
        }

        $previousChecksum = self::GENESIS_CHECKSUM;

        foreach ($checkpoints as $checkpoint) {
            $status = $checkpoint['status'] ?? null;
            $payload = $checkpoint['payload'] ?? null;
            $actualChecksum = $checkpoint['checksum'] ?? ($checkpoint['audit_checksum'] ?? null);

            if (!is_string($status) || !is_array($payload) || !is_string($actualChecksum)) {
                return false;
            }

            if (array_key_exists('previous_checksum', $checkpoint)) {
                $recordedPrevious = $checkpoint['previous_checksum'];
                if (!is_string($recordedPrevious) || !hash_equals($previousChecksum, $recordedPrevious)) {
                    return false;
                }
            }

            /** @var array<string, mixed> $typedPayload */
            $typedPayload = $payload;
            $expectedChecksum = $this->compute(
                $previousChecksum,
                $tenantId,
                $idempotencyKey,
                $status,
                $typedPayload
            );

            if (!hash_equals($expectedChecksum, strtolower($actualChecksum))) {
                return false;
            }

            $previousChecksum = $expectedChecksum;
        }

        return true;
    }

    /**
     * @param array<int|string, mixed> $data
     */
    private function canonicalJson(array $data): string
    {
        $sorted = $this->sortRecursive($data);

        return json_encode(
            $sorted,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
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
