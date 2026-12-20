<?php

declare(strict_types=1);

namespace App\Production\Batch14\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch14\Repositories\F67RegionalResidencyRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F67: Regional Residency & R08 PCI-Free Vault — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Region-pinned residency enforcement (EU|IN|US|UK) rejecting cross-region PII placement (400)
 *  - PCI-DSS SAQ-A raw PAN prohibition rejecting contains_raw_pan = true (400)
 *  - Real AES-256-GCM E2EE vaulting (R08) with tenant+region derived key, random 12-byte IV, auth tag
 *  - Zero-PII-leak storage & anonymized SHA-256 regional rollup token (cross_region_pii_leaks = 0)
 *  - [SES-2] deterministic fallback when tenant degrades: anonymized rollup token only, no encrypted blob
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F67RegionalResidencyService
{
    public const EVENT_TYPE = 'com.meridian.r20.regional_residency_r08_pci_free_vault.v1';
    public const SOURCE = '/api/v2/invoise_rj/regional-residency';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/regional-residency-r08-pci-free-vault';
    public const CONTRACT_VERSION = 'internal.core.v1';
    public const KEY_VERSION = 'r08-kms-v1';

    /** @var list<string> */
    private const ALLOWED_REGIONS = ['EU', 'IN', 'US', 'UK'];

    /** @var list<string> */
    private const ALLOWED_FRAMEWORKS = ['GDPR', 'DPDP', 'PCI_SAQ_A'];

    public function __construct(
        private readonly F67RegionalResidencyRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                ['replayed' => true, 'status' => $existing['status']],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->vaultRecord($validated, $principal->tenantId, $secret, $degraded);
        $persistedPayload = $this->redactPayloadForPersistence($validated);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $persistedPayload,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f67_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: (string) $computed['status'],
            payload: $persistedPayload,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'vault_record_id' => $validated['vault_record_id'],
                'data_region' => $validated['data_region'],
                'compliance_framework' => $validated['compliance_framework'],
                'cross_region_pii_leaks' => 0,
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Regional residency vault record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Regional residency vault record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->vaultRecord($validated, $principal->tenantId, $secret, $degraded);
        $persistedPayload = $this->redactPayloadForPersistence($validated);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $persistedPayload,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: (string) $computed['status'],
            payload: $persistedPayload,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'data_region' => $validated['data_region'],
                'cross_region_pii_leaks' => 0,
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Regional residency vault record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   vault_record_id: string,
     *   data_region: string,
     *   target_storage_region: string,
     *   compliance_framework: string,
     *   pii_payload: string,
     *   contains_raw_pan: bool
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(400, 'UNSUPPORTED_CONTRACT_VERSION', 'contract_version must be ' . self::CONTRACT_VERSION . '.', retryable: false);
        }

        $vaultRecordId = trim((string) ($payload['vault_record_id'] ?? ''));
        $dataRegion = strtoupper(trim((string) ($payload['data_region'] ?? '')));
        $targetStorageRegion = strtoupper(trim((string) ($payload['target_storage_region'] ?? '')));
        $complianceFramework = strtoupper(trim((string) ($payload['compliance_framework'] ?? '')));
        $piiPayload = (string) ($payload['pii_payload'] ?? '');

        if ($vaultRecordId === '' || trim($piiPayload) === '') {
            throw new ProdFeatureException(400, 'INVALID_VAULT_PAYLOAD', 'vault_record_id and non-empty pii_payload are required.', retryable: false);
        }
        if (! in_array($dataRegion, self::ALLOWED_REGIONS, true) || ! in_array($targetStorageRegion, self::ALLOWED_REGIONS, true)) {
            throw new ProdFeatureException(400, 'INVALID_REGION', 'data_region and target_storage_region must be one of EU, IN, US, or UK.', retryable: false);
        }
        if (! in_array($complianceFramework, self::ALLOWED_FRAMEWORKS, true)) {
            throw new ProdFeatureException(400, 'INVALID_COMPLIANCE_FRAMEWORK', 'compliance_framework must be one of GDPR, DPDP, or PCI_SAQ_A.', retryable: false);
        }

        $rawPan = $payload['contains_raw_pan'] ?? false;
        if (! is_bool($rawPan)) {
            throw new ProdFeatureException(400, 'INVALID_VAULT_PAYLOAD', 'contains_raw_pan must be a boolean.', retryable: false);
        }

        if ($dataRegion !== $targetStorageRegion) {
            throw new ProdFeatureException(
                400,
                'CROSS_REGION_PII_RESIDENCY_VIOLATION',
                'data_region must match target_storage_region to prevent cross-region PII leakage.',
                retryable: false,
            );
        }

        if ($rawPan === true) {
            throw new ProdFeatureException(
                400,
                'PCI_SAQ_A_RAW_PAN_FORBIDDEN',
                'Raw PAN storage is forbidden under PCI-DSS SAQ-A.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'vault_record_id' => $vaultRecordId,
            'data_region' => $dataRegion,
            'target_storage_region' => $targetStorageRegion,
            'compliance_framework' => $complianceFramework,
            'pii_payload' => $piiPayload,
            'contains_raw_pan' => false,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   vault_record_id: string,
     *   data_region: string,
     *   target_storage_region: string,
     *   compliance_framework: string,
     *   pii_payload: string,
     *   contains_raw_pan: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function vaultRecord(array $validated, string $tenantId, string $secret, bool $degraded): array
    {
        $anonymizedRollupToken = hash('sha256', $tenantId . '|' . $validated['data_region'] . '|' . $validated['vault_record_id']);

        if ($degraded) {
            return [
                'contract_version' => $validated['contract_version'],
                'status' => 'degraded_anon_aggregate_only',
                'vault_record_id' => $validated['vault_record_id'],
                'data_region' => $validated['data_region'],
                'target_storage_region' => $validated['target_storage_region'],
                'compliance_framework' => $validated['compliance_framework'],
                'key_version' => self::KEY_VERSION,
                'cross_region_pii_leaks' => 0,
                'anonymized_rollup_token' => $anonymizedRollupToken,
            ];
        }

        $key = hash('sha256', $secret . '|' . $tenantId . '|' . $validated['data_region'], true);
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $validated['pii_payload'],
            'aes-256-gcm',
            $key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
        );

        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new ProdFeatureException(500, 'VAULT_ENCRYPTION_FAILED', 'AES-256-GCM encryption failed.', retryable: true);
        }

        return [
            'contract_version' => $validated['contract_version'],
            'status' => 'pinned_and_encrypted',
            'vault_record_id' => $validated['vault_record_id'],
            'data_region' => $validated['data_region'],
            'target_storage_region' => $validated['target_storage_region'],
            'compliance_framework' => $validated['compliance_framework'],
            'ciphertext_b64' => base64_encode($ciphertext),
            'iv_b64' => base64_encode($iv),
            'auth_tag_b64' => base64_encode($tag),
            'key_version' => self::KEY_VERSION,
            'cross_region_pii_leaks' => 0,
            'anonymized_rollup_token' => $anonymizedRollupToken,
        ];
    }

    /**
     * Strips plaintext pii_payload before persistence so raw PII is never stored in payload_json.
     *
     * @param  array{
     *   contract_version: string,
     *   vault_record_id: string,
     *   data_region: string,
     *   target_storage_region: string,
     *   compliance_framework: string,
     *   pii_payload: string,
     *   contains_raw_pan: bool
     * }  $validated
     * @return array<string, mixed>
     */
    private function redactPayloadForPersistence(array $validated): array
    {
        return [
            'contract_version' => $validated['contract_version'],
            'vault_record_id' => $validated['vault_record_id'],
            'data_region' => $validated['data_region'],
            'target_storage_region' => $validated['target_storage_region'],
            'compliance_framework' => $validated['compliance_framework'],
            'contains_raw_pan' => $validated['contains_raw_pan'],
            'pii_payload_bytes' => strlen($validated['pii_payload']),
            'pii_payload_sha256' => hash('sha256', $validated['pii_payload']),
        ];
    }
}
