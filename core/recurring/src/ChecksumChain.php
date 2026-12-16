<?php

declare(strict_types=1);

namespace Core\Recurring;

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
        $canonical = $this->canonicalize([
            'previous_checksum' => $previousChecksum,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'payload' => $payload,
        ]);

        $encoded = json_encode(
            $canonical,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        return hash('sha256', $encoded);
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function verifyStep(
        string $expectedChecksum,
        string $previousChecksum,
        string $tenantId,
        string $idempotencyKey,
        string $status,
        array $payload
    ): bool {
        $computed = $this->compute($previousChecksum, $tenantId, $idempotencyKey, $status, $payload);

        return hash_equals($expectedChecksum, $computed);
    }

    /**
     * @param array<int, mixed> $checkpoints
     */
    public function verifyChain(array $checkpoints, string $tenantId, string $idempotencyKey): bool
    {
        if ($checkpoints === []) {
            return false;
        }

        $expectedPrevious = self::GENESIS_CHECKSUM;

        foreach ($checkpoints as $checkpoint) {
            if (!is_array($checkpoint)) {
                return false;
            }

            $previousChecksum = $checkpoint['previous_checksum'] ?? null;
            $checksum = $checkpoint['checksum'] ?? $checkpoint['audit_checksum'] ?? null;
            $status = $checkpoint['status'] ?? null;
            $payload = $checkpoint['payload'] ?? null;

            if (
                !is_string($previousChecksum)
                || !is_string($checksum)
                || !is_string($status)
                || !is_array($payload)
            ) {
                return false;
            }

            if (!hash_equals($expectedPrevious, $previousChecksum)) {
                return false;
            }

            if (!$this->verifyStep($checksum, $previousChecksum, $tenantId, $idempotencyKey, $status, $payload)) {
                return false;
            }

            $expectedPrevious = $checksum;
        }

        return true;
    }

    private function canonicalize(mixed $value): mixed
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
        $sorted = [];
        foreach ($value as $key => $item) {
            $sorted[(string) $key] = $this->canonicalize($item);
        }

        return $sorted;
    }
}
