<?php

declare(strict_types=1);

namespace Core\Ts;

class ChecksumChain
{
    public const GENESIS_CHECKSUM = '0000000000000000000000000000000000000000000000000000000000000000';

    private TsBillingMeteringSidecarApiSchema $schema;

    public function __construct(?TsBillingMeteringSidecarApiSchema $schema = null)
    {
        $this->schema = $schema ?? new TsBillingMeteringSidecarApiSchema();
    }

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
        $canonical = $this->schema->canonicalJson([
            'previous_checksum' => $previousChecksum,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'payload' => $payload,
        ]);

        return hash('sha256', $canonical);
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
     * @param list<array<string, mixed>> $checkpoints
     */
    public function verifyChain(array $checkpoints, string $tenantId, string $idempotencyKey): bool
    {
        if ($checkpoints === []) {
            return true;
        }

        $expectedPrevious = self::GENESIS_CHECKSUM;

        foreach ($checkpoints as $checkpoint) {
            if (
                !isset($checkpoint['previous_checksum'], $checkpoint['audit_checksum'], $checkpoint['status'], $checkpoint['payload'])
                || !is_string($checkpoint['previous_checksum'])
                || !is_string($checkpoint['audit_checksum'])
                || !is_string($checkpoint['status'])
                || !is_array($checkpoint['payload'])
            ) {
                return false;
            }

            if (!hash_equals($expectedPrevious, $checkpoint['previous_checksum'])) {
                return false;
            }

            if (
                !$this->verifyStep(
                    $checkpoint['audit_checksum'],
                    $checkpoint['previous_checksum'],
                    $tenantId,
                    $idempotencyKey,
                    $checkpoint['status'],
                    $checkpoint['payload']
                )
            ) {
                return false;
            }

            $expectedPrevious = $checkpoint['audit_checksum'];
        }

        return true;
    }
}
