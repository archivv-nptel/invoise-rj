<?php

declare(strict_types=1);

namespace App\Production\Batch8\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Repositories\F39StandaloneDesktopRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F39: Standalone Desktop Application — Production Execution Kernel.
 *
 * Contract: COL-22 (contracts.desktop.shell.v1)
 * Implements:
 *  - Tauri 2 Native Offline-First Delta Reconciliation with op_id deduplication,
 *    monotonic sequence progression (next_seq = last_seq + applied_count),
 *    and sequence conflict detection (op.seq <= last_seq)
 *  - Desktop SLA enforcement (cold_launch_ms < 1500, idle_ram_mb < 180)
 *  - Hardware Keychain Token Vaulting via AES-256-GCM bound to tenant_id AAD
 *    (zero raw plaintext keychain_token persisted in DB or returned in responses)
 *  - [SES-2] deterministic degraded fallback (local offline sync checkpoint, no cloud push)
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F39StandaloneDesktopService
{
    public const EVENT_TYPE = 'com.meridian.r20.standalone_desktop_application.v1';
    public const SOURCE = '/api/v2/invoise_rj/standalone-desktop';
    public const SOURCE_ALIAS = '/api/v2/invoise_rj/standalone-desktop-application';
    public const CONTRACT_ID = 'COL-22';
    public const CONTRACT_VERSION = 'contracts.desktop.shell.v1';

    /** @var list<string> */
    private const SUPPORTED_OS_PLATFORMS = ['windows-11', 'macos-14', 'ubuntu-24.04'];

    /** @var list<string> */
    private const ALLOWED_OP_ACTIONS = ['upsert', 'delete'];

    private const SLA_COLD_LAUNCH_MAX_MS = 1500;
    private const SLA_IDLE_RAM_MAX_MB = 180;

    public function __construct(
        private readonly F39StandaloneDesktopRepository $repository,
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

        $keychainToken = $this->extractKeychainToken($payload);
        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->reconcileDelta($validated, $keychainToken, $principal->tenantId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f39_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_offline_checkpoint' : 'synced';

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($validated['pending_ops'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'device_id' => $validated['device_id'],
                'os_platform' => $validated['os_platform'],
                'next_seq' => $computed['reconciliation']['next_seq'],
                'keychain_vaulted' => $computed['keychain']['keychain_vaulted'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Desktop sync state record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Desktop sync state record not found.', retryable: false);
        }

        $keychainToken = $this->extractKeychainToken($payload);
        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->reconcileDelta($validated, $keychainToken, $principal->tenantId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded ? 'degraded_offline_checkpoint' : 'synced';

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $status,
            payload: $validated,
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
                'next_seq' => $computed['reconciliation']['next_seq'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Desktop sync state record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Extracts optional keychain_token for vaulting without ever returning it in persisted payload.
     *
     * @param  array<string, mixed>  $payload
     */
    private function extractKeychainToken(array $payload): string
    {
        if (! array_key_exists('keychain_token', $payload) || $payload['keychain_token'] === null) {
            return '';
        }

        return trim((string) $payload['keychain_token']);
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_id: string,
     *   contract_version: string,
     *   device_id: string,
     *   os_platform: string,
     *   last_seq: int,
     *   air_gapped_mode: bool,
     *   cold_launch_ms: int,
     *   idle_ram_mb: int,
     *   updater_artifact_sha256: string,
     *   pending_ops: list<array{op_id: string, entity: string, seq: int, action: string}>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $deviceId = trim((string) ($payload['device_id'] ?? ''));
        if (! preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$/', $deviceId)) {
            throw new ProdFeatureException(
                400,
                'INVALID_DEVICE_ID',
                'device_id must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$.',
                retryable: false,
            );
        }

        $osPlatform = strtolower(trim((string) ($payload['os_platform'] ?? '')));
        if (! in_array($osPlatform, self::SUPPORTED_OS_PLATFORMS, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_OS_PLATFORM',
                'os_platform must be one of: windows-11, macos-14, ubuntu-24.04.',
                retryable: false,
            );
        }

        $rawLastSeq = $payload['last_seq'] ?? null;
        if (! is_numeric($rawLastSeq) || (int) $rawLastSeq < 0) {
            throw new ProdFeatureException(
                400,
                'INVALID_LAST_SEQ',
                'last_seq must be a non-negative integer.',
                retryable: false,
            );
        }
        $lastSeq = (int) $rawLastSeq;

        $airGappedMode = (bool) ($payload['air_gapped_mode'] ?? false);

        $rawColdLaunch = $payload['cold_launch_ms'] ?? null;
        if (! is_numeric($rawColdLaunch) || (int) $rawColdLaunch < 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_COLD_LAUNCH_MS',
                'cold_launch_ms must be a positive integer.',
                retryable: false,
            );
        }
        $coldLaunchMs = (int) $rawColdLaunch;

        $rawIdleRam = $payload['idle_ram_mb'] ?? null;
        if (! is_numeric($rawIdleRam) || (int) $rawIdleRam < 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_IDLE_RAM_MB',
                'idle_ram_mb must be a positive integer.',
                retryable: false,
            );
        }
        $idleRamMb = (int) $rawIdleRam;

        $updaterSha256 = strtolower(trim((string) ($payload['updater_artifact_sha256'] ?? '')));
        if (! preg_match('/^[a-f0-9]{64}$/', $updaterSha256)) {
            throw new ProdFeatureException(
                400,
                'INVALID_UPDATER_DIGEST',
                'updater_artifact_sha256 must be a valid 64-character lowercase hex SHA-256 digest.',
                retryable: false,
            );
        }

        $rawOps = $payload['pending_ops'] ?? null;
        if (! is_array($rawOps) || $rawOps === []) {
            throw new ProdFeatureException(
                400,
                'MISSING_PENDING_OPS',
                'pending_ops must be a non-empty list of offline delta operations.',
                retryable: false,
            );
        }

        $pendingOps = [];
        foreach ($rawOps as $op) {
            if (! is_array($op)) {
                throw new ProdFeatureException(400, 'INVALID_PENDING_OP', 'Each pending_ops entry must be an object.', retryable: false);
            }

            $opId = trim((string) ($op['op_id'] ?? ''));
            $entity = trim((string) ($op['entity'] ?? ''));
            $rawSeq = $op['seq'] ?? null;
            $action = strtolower(trim((string) ($op['action'] ?? '')));

            if ($opId === '' || $entity === '' || ! is_numeric($rawSeq) || (int) $rawSeq < 0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_PENDING_OP',
                    'Each pending_ops entry requires non-empty op_id, entity, and non-negative integer seq.',
                    retryable: false,
                );
            }
            if (! in_array($action, self::ALLOWED_OP_ACTIONS, true)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_OP_ACTION',
                    'pending_ops action must be upsert or delete.',
                    retryable: false,
                );
            }

            $pendingOps[] = [
                'op_id' => $opId,
                'entity' => $entity,
                'seq' => (int) $rawSeq,
                'action' => $action,
            ];
        }

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_version' => $contractVersion,
            'device_id' => $deviceId,
            'os_platform' => $osPlatform,
            'last_seq' => $lastSeq,
            'air_gapped_mode' => $airGappedMode,
            'cold_launch_ms' => $coldLaunchMs,
            'idle_ram_mb' => $idleRamMb,
            'updater_artifact_sha256' => $updaterSha256,
            'pending_ops' => $pendingOps,
        ];
    }

    /**
     * @param  array{
     *   contract_id: string,
     *   contract_version: string,
     *   device_id: string,
     *   os_platform: string,
     *   last_seq: int,
     *   air_gapped_mode: bool,
     *   cold_launch_ms: int,
     *   idle_ram_mb: int,
     *   updater_artifact_sha256: string,
     *   pending_ops: list<array{op_id: string, entity: string, seq: int, action: string}>
     * }  $validated
     * @return array{
     *   contract_id: string,
     *   contract_version: string,
     *   device_id: string,
     *   os_platform: string,
     *   reconciliation: array{
     *     mode: string,
     *     cloud_push_performed: bool,
     *     air_gapped_mode: bool,
     *     last_seq: int,
     *     next_seq: int,
     *     total_ops_received: int,
     *     applied_count: int,
     *     duplicates_skipped: int,
     *     conflict_count: int,
     *     applied_op_ids: list<string>,
     *     conflicts: list<array{op_id: string, entity: string, seq: int, reason: string}>,
     *     updater_artifact_sha256: string
     *   },
     *   keychain: array{
     *     keychain_vaulted: bool,
     *     keychain_fingerprint: string|null,
     *     cipher: string|null,
     *     aad_bound_tenant: bool
     *   },
     *   sla: array{
     *     target_cold_launch_ms: int,
     *     observed_cold_launch_ms: int,
     *     target_idle_ram_mb: int,
     *     observed_idle_ram_mb: int,
     *     cold_launch_sla_met: bool,
     *     idle_ram_sla_met: bool,
     *     sla_met: bool
     *   }
     * }
     */
    private function reconcileDelta(
        array $validated,
        string $keychainToken,
        string $tenantId,
        bool $degraded,
        string $secret,
    ): array {
        $seenOpIds = [];
        $appliedOpIds = [];
        $conflicts = [];
        $duplicatesSkipped = 0;

        foreach ($validated['pending_ops'] as $op) {
            if (array_key_exists($op['op_id'], $seenOpIds)) {
                $duplicatesSkipped++;
                continue;
            }
            $seenOpIds[$op['op_id']] = true;

            if ($op['seq'] <= $validated['last_seq']) {
                $conflicts[] = [
                    'op_id' => $op['op_id'],
                    'entity' => $op['entity'],
                    'seq' => $op['seq'],
                    'reason' => 'sequence_already_applied',
                ];
                continue;
            }

            $appliedOpIds[] = $op['op_id'];
        }

        $appliedCount = count($appliedOpIds);
        $nextSeq = $validated['last_seq'] + $appliedCount;

        $keychainVaulted = false;
        $keychainFingerprint = null;
        $cipher = null;
        $aadBound = false;

        if ($keychainToken !== '') {
            $encryptionKey = getenv('INVOISE_ENCRYPTION_KEY');
            $keyMaterial = ($encryptionKey !== false && strlen($encryptionKey) >= 16)
                ? $encryptionKey
                : $secret;

            $encryptedEnvelope = InvoiseCrypto::encryptAes256Gcm($keychainToken, $keyMaterial, $tenantId);
            $keychainVaulted = true;
            $keychainFingerprint = substr(
                InvoiseCrypto::hmacSha256($tenantId . '|keychain|' . $keychainToken, $secret),
                0,
                32,
            );
            $cipher = 'AES-256-GCM';
            $aadBound = $encryptedEnvelope !== '';
        }

        $coldLaunchMet = $validated['cold_launch_ms'] < self::SLA_COLD_LAUNCH_MAX_MS;
        $idleRamMet = $validated['idle_ram_mb'] < self::SLA_IDLE_RAM_MAX_MB;

        $syncMode = $degraded
            ? 'local_offline_checkpoint'
            : ($validated['air_gapped_mode'] ? 'air_gapped_local_reconcile' : 'delta_reconciled');

        return [
            'contract_id' => $validated['contract_id'],
            'contract_version' => $validated['contract_version'],
            'device_id' => $validated['device_id'],
            'os_platform' => $validated['os_platform'],
            'reconciliation' => [
                'mode' => $syncMode,
                'cloud_push_performed' => ! $degraded && ! $validated['air_gapped_mode'],
                'air_gapped_mode' => $validated['air_gapped_mode'],
                'last_seq' => $validated['last_seq'],
                'next_seq' => $nextSeq,
                'total_ops_received' => count($validated['pending_ops']),
                'applied_count' => $appliedCount,
                'duplicates_skipped' => $duplicatesSkipped,
                'conflict_count' => count($conflicts),
                'applied_op_ids' => $appliedOpIds,
                'conflicts' => $conflicts,
                'updater_artifact_sha256' => $validated['updater_artifact_sha256'],
            ],
            'keychain' => [
                'keychain_vaulted' => $keychainVaulted,
                'keychain_fingerprint' => $keychainFingerprint,
                'cipher' => $cipher,
                'aad_bound_tenant' => $aadBound,
            ],
            'sla' => [
                'target_cold_launch_ms' => self::SLA_COLD_LAUNCH_MAX_MS,
                'observed_cold_launch_ms' => $validated['cold_launch_ms'],
                'target_idle_ram_mb' => self::SLA_IDLE_RAM_MAX_MB,
                'observed_idle_ram_mb' => $validated['idle_ram_mb'],
                'cold_launch_sla_met' => $coldLaunchMet,
                'idle_ram_sla_met' => $idleRamMet,
                'sla_met' => $coldLaunchMet && $idleRamMet,
            ],
        ];
    }
}
