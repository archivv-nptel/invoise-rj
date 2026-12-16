<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Tamper-evident SHA-256 audit checksum chain for execution checkpoints.
 */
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
        $canonicalPayload = self::encodeCanonical($payload);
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

        return hash_equals($computed, $expectedChecksum);
    }

    /**
     * @param list<array<string, mixed>> $checkpoints
     */
    public function verifyChain(array $checkpoints, string $tenantId, string $idempotencyKey): bool
    {
        if ($checkpoints === []) {
            return false;
        }

        $expectedPrevious = self::GENESIS_CHECKSUM;

        foreach ($checkpoints as $checkpoint) {
            $previous = $checkpoint['previous_checksum'] ?? null;
            $checksum = $checkpoint['checksum'] ?? ($checkpoint['audit_checksum'] ?? null);
            $status = $checkpoint['status'] ?? null;
            $payload = $checkpoint['payload'] ?? [];

            if (
                !is_string($previous)
                || !is_string($checksum)
                || !is_string($status)
                || !is_array($payload)
            ) {
                return false;
            }

            if (!hash_equals($expectedPrevious, $previous)) {
                return false;
            }

            /** @var array<string, mixed> $typedPayload */
            $typedPayload = $payload;
            if (!$this->verifyStep($checksum, $previous, $tenantId, $idempotencyKey, $status, $typedPayload)) {
                return false;
            }

            $expectedPrevious = $checksum;
        }

        return true;
    }

    /**
     * @param array<mixed> $data
     */
    private static function encodeCanonical(array $data): string
    {
        $sorted = self::sortRecursive($data);

        return json_encode($sorted, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private static function sortRecursive(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (!array_is_list($value)) {
            ksort($value);
        }

        foreach ($value as $key => $item) {
            $value[$key] = self::sortRecursive($item);
        }

        return $value;
    }
}
