<?php

declare(strict_types=1);

namespace App\Production\Batch4\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Repositories\F18E2eeVaultRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F18: R08 Zero-Knowledge E2EE Sensitive Vault Mode — Production Execution Kernel.
 *
 * Contract: contracts.auth.rebac.grpc.v1 (OWN-19)
 * Implements:
 *  - Envelope AES-256-GCM encryption via InvoiseCrypto::encryptAes256Gcm bound to tenant_id AAD
 *    (NEVER persists or returns raw plaintext_secret in DB payload, result, or event)
 *  - Zanzibar-style ReBAC relationship graph evaluation over tuples with transitive/group-member
 *    resolution, visited-set cycle detection, and < 6ms P99 cached decision telemetry
 *  - Tamper-evident SHA-256 audit hash chaining across tenant ledger records
 *  - [SES-2] deterministic fail-closed cached ReBAC fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F18E2eeVaultService
{
    public const EVENT_TYPE = 'com.meridian.r20.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1';
    public const SOURCE = '/api/v2/invoise_rj/r08-zero-knowledge-e2ee-sensitive-vault-mode';
    public const CONTRACT_VERSION = 'contracts.auth.rebac.grpc.v1';

    private const GENESIS_AUDIT_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    private const REBAC_P99_BUDGET_MS = 6.0;
    private const MAX_REBAC_HOPS = 64;

    /**
     * Per-tenant in-process ReBAC decision cache keyed by "<tenant_id>:<cache_key>".
     *
     * @var array<string, array{decision: string, cycle_detected: bool, hops: int, visited_nodes: int}>
     */
    private array $rebacDecisionCache = [];

    public function __construct(
        private readonly F18E2eeVaultRepository $repository,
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

        $sanitized = $this->validateAndEncrypt($payload, $principal->tenantId);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $previousChecksum = $this->resolvePreviousAuditChecksum($principal->tenantId);
        $computed = $this->evaluateVaultAndChain(
            $sanitized,
            $principal->tenantId,
            $previousChecksum,
            $degraded,
        );

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $sanitized,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f18_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'vault_degraded' : 'active',
            payload: $sanitized,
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
                'vault_id' => $sanitized['vault_id'],
                'envelope_sha256' => $sanitized['envelope_sha256'],
                'rebac_decision' => $computed['rebac_decision'],
                'audit_chain_hash' => $computed['audit_chain_hash'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'E2EE vault record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'E2EE vault record not found.', retryable: false);
        }

        $existingPayload = is_array($existing['payload']) ? $existing['payload'] : [];
        $merged = array_merge($existingPayload, $payload);
        $sanitized = $this->validateAndEncrypt($merged, $principal->tenantId, $existingPayload);

        $newStatus = isset($payload['status']) && $payload['status'] === 'sealed' ? 'sealed' : 'active';
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        if ($degraded && $newStatus === 'active') {
            $newStatus = 'vault_degraded';
        }

        $previousChecksum = (string) $existing['audit_checksum'];
        $computed = $this->evaluateVaultAndChain(
            $sanitized,
            $principal->tenantId,
            $previousChecksum,
            $degraded,
        );

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $sanitized,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $newStatus,
            payload: $sanitized,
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
                'status' => $newStatus,
                'version' => $updated['version'],
                'rebac_decision' => $computed['rebac_decision'],
                'audit_chain_hash' => $computed['audit_chain_hash'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array{deleted: bool, id: string, immutable_quota_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'E2EE vault record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * Validates input, encrypts plaintext_secret with AES-256-GCM bound to tenant_id AAD,
     * and strips raw plaintext_secret so it is NEVER persisted or returned.
     *
     * @param  array<string, mixed>  $payload
     * @param  array<string, mixed>|null  $existingPayload
     * @return array{
     *   contract_version: string,
     *   vault_id: string,
     *   key_id: string,
     *   cipher: string,
     *   aad_binding: string,
     *   encrypted_envelope: string,
     *   envelope_sha256: string,
     *   plaintext_stored: bool,
     *   tuples: array<int, array{object: string, relation: string, subject: string}>,
     *   check: array{object: string, relation: string, subject: string}
     * }
     */
    private function validateAndEncrypt(array $payload, string $tenantId, ?array $existingPayload = null): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'INVALID_CONTRACT_VERSION',
                'contract_version must be contracts.auth.rebac.grpc.v1.',
                retryable: false,
            );
        }

        $vaultId = trim((string) ($payload['vault_id'] ?? ''));
        if ($vaultId === '' || strlen($vaultId) > 64) {
            throw new ProdFeatureException(400, 'INVALID_VAULT_ID', 'vault_id must be 1..64 characters.', retryable: false);
        }

        $keyId = trim((string) ($payload['key_id'] ?? 'kek-default-v1'));
        if ($keyId === '' || strlen($keyId) > 64) {
            throw new ProdFeatureException(400, 'INVALID_KEY_ID', 'key_id must be 1..64 characters.', retryable: false);
        }

        $encryptedEnvelope = '';
        if (isset($payload['plaintext_secret']) && is_string($payload['plaintext_secret']) && $payload['plaintext_secret'] !== '') {
            $keyMaterial = $this->resolveEncryptionKey();
            $encryptedEnvelope = InvoiseCrypto::encryptAes256Gcm(
                $payload['plaintext_secret'],
                $keyMaterial,
                $tenantId,
            );
        } elseif ($existingPayload !== null && isset($existingPayload['encrypted_envelope']) && is_string($existingPayload['encrypted_envelope']) && $existingPayload['encrypted_envelope'] !== '') {
            $encryptedEnvelope = $existingPayload['encrypted_envelope'];
        } else {
            throw new ProdFeatureException(
                400,
                'MISSING_PLAINTEXT_SECRET',
                'plaintext_secret is required and must be a non-empty string.',
                retryable: false,
            );
        }

        $envelopeSha256 = InvoiseCrypto::sha256Hex($encryptedEnvelope);

        $rawTuples = $payload['tuples'] ?? null;
        if (! is_array($rawTuples)) {
            throw new ProdFeatureException(400, 'INVALID_TUPLES', 'tuples must be an array of {object, relation, subject} entries.', retryable: false);
        }

        $tuples = [];
        foreach ($rawTuples as $tuple) {
            if (! is_array($tuple)) {
                throw new ProdFeatureException(400, 'INVALID_TUPLE_ENTRY', 'Each tuple must be an associative array.', retryable: false);
            }
            $obj = trim((string) ($tuple['object'] ?? ''));
            $rel = trim((string) ($tuple['relation'] ?? ''));
            $sub = trim((string) ($tuple['subject'] ?? ''));
            if ($obj === '' || $rel === '' || $sub === '' || strlen($obj) > 128 || strlen($rel) > 64 || strlen($sub) > 128) {
                throw new ProdFeatureException(
                    422,
                    'MALFORMED_REBAC_TUPLE',
                    'Each tuple requires non-empty object, relation, and subject strings.',
                    retryable: false,
                );
            }
            $tuples[] = [
                'object' => $obj,
                'relation' => $rel,
                'subject' => $sub,
            ];
        }

        $rawCheck = $payload['check'] ?? null;
        if (is_array($rawCheck)) {
            $checkObj = trim((string) ($rawCheck['object'] ?? ''));
            $checkRel = trim((string) ($rawCheck['relation'] ?? ''));
            $checkSub = trim((string) ($rawCheck['subject'] ?? ''));
        } else {
            $checkObj = trim((string) ($payload['check_object'] ?? ''));
            $checkRel = trim((string) ($payload['check_relation'] ?? ''));
            $checkSub = trim((string) ($payload['check_subject'] ?? ''));
        }

        if ($checkObj === '' || $checkRel === '' || $checkSub === '') {
            throw new ProdFeatureException(
                400,
                'INVALID_REBAC_CHECK',
                'check must specify non-empty object, relation, and subject.',
                retryable: false,
            );
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'vault_id' => $vaultId,
            'key_id' => $keyId,
            'cipher' => 'aes-256-gcm',
            'aad_binding' => $tenantId,
            'encrypted_envelope' => $encryptedEnvelope,
            'envelope_sha256' => $envelopeSha256,
            'plaintext_stored' => false,
            'tuples' => $tuples,
            'check' => [
                'object' => $checkObj,
                'relation' => $checkRel,
                'subject' => $checkSub,
            ],
        ];
    }

    /**
     * Evaluates Zanzibar-style ReBAC graph (with transitive group-member resolution & cycle detection),
     * captures < 6ms P99 telemetry, applies [SES-2] degraded fallback, and computes audit hash chain.
     *
     * @param  array{
     *   contract_version: string,
     *   vault_id: string,
     *   key_id: string,
     *   cipher: string,
     *   aad_binding: string,
     *   encrypted_envelope: string,
     *   envelope_sha256: string,
     *   plaintext_stored: bool,
     *   tuples: array<int, array{object: string, relation: string, subject: string}>,
     *   check: array{object: string, relation: string, subject: string}
     * }  $sanitized
     * @return array<string, mixed>
     */
    private function evaluateVaultAndChain(
        array $sanitized,
        string $tenantId,
        string $previousAuditChecksum,
        bool $degraded,
    ): array {
        $rebacStartedAt = hrtime(true);

        $decisionCacheKey = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $tenantId,
            'tuples' => $sanitized['tuples'],
            'check' => $sanitized['check'],
        ]);
        $scopedCacheKey = $tenantId . ':' . $decisionCacheKey;

        $cacheHit = isset($this->rebacDecisionCache[$scopedCacheKey]);
        if ($cacheHit) {
            $eval = $this->rebacDecisionCache[$scopedCacheKey];
        } elseif ($degraded) {
            // [SES-2] Fail-closed cached ReBAC fallback when tenant is degraded and no cached decision exists
            $eval = [
                'decision' => 'deny',
                'cycle_detected' => false,
                'hops' => 0,
                'visited_nodes' => 0,
            ];
        } else {
            $eval = $this->evaluateRebacGraph($sanitized['tuples'], $sanitized['check']);
            $this->rebacDecisionCache[$scopedCacheKey] = $eval;
        }

        $rebacElapsedMs = round((hrtime(true) - $rebacStartedAt) / 1_000_000, 3);

        $auditChainHash = InvoiseCrypto::sha256Hex(
            $previousAuditChecksum . ':' . $sanitized['envelope_sha256'] . ':' . $tenantId
        );

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'vault_envelope' => [
                'vault_id' => $sanitized['vault_id'],
                'key_id' => $sanitized['key_id'],
                'cipher' => $sanitized['cipher'],
                'aad_binding' => $sanitized['aad_binding'],
                'envelope_sha256' => $sanitized['envelope_sha256'],
                'encrypted_envelope' => $sanitized['encrypted_envelope'],
                'plaintext_stored' => false,
            ],
            'rebac_decision' => $eval['decision'],
            'rebac_evaluation' => [
                'check' => $sanitized['check'],
                'decision' => $eval['decision'],
                'cycle_detected' => $eval['cycle_detected'],
                'hops' => $eval['hops'],
                'visited_nodes' => $eval['visited_nodes'],
                'tuple_count' => count($sanitized['tuples']),
            ],
            'rebac_telemetry' => [
                'p99_budget_ms' => self::REBAC_P99_BUDGET_MS,
                'measured_ms' => $rebacElapsedMs,
                'within_p99_sla' => $rebacElapsedMs < self::REBAC_P99_BUDGET_MS,
                'cache_hit' => $cacheHit,
                'decision_cache_key' => $decisionCacheKey,
            ],
            'audit_chain' => [
                'previous_audit_checksum' => $previousAuditChecksum,
                'envelope_sha256' => $sanitized['envelope_sha256'],
                'audit_chain_hash' => $auditChainHash,
            ],
            'audit_chain_hash' => $auditChainHash,
            'degraded_fallback_used' => $degraded,
            'fallback_mode' => $degraded ? 'fail_closed_cached_rebac' : 'live_rebac_evaluator',
        ];
    }

    /**
     * Zanzibar-style BFS ReBAC evaluator supporting:
     *  - Direct tuple matches: (object, relation, subject)
     *  - Userset indirection: (object, relation, group:x#member) -> checks (group:x, member, subject)
     *  - Implicit group membership: (object, relation, group:x) -> checks (group:x, member, subject)
     *  - Visited-set cycle detection so cyclic graphs terminate safely in bounded steps
     *
     * @param  array<int, array{object: string, relation: string, subject: string}>  $tuples
     * @param  array{object: string, relation: string, subject: string}  $check
     * @return array{decision: string, cycle_detected: bool, hops: int, visited_nodes: int}
     */
    private function evaluateRebacGraph(array $tuples, array $check): array
    {
        /** @var array<string, array<int, string>> $adjacency */
        $adjacency = [];
        foreach ($tuples as $tuple) {
            $key = $tuple['object'] . '|' . $tuple['relation'];
            $adjacency[$key][] = $tuple['subject'];
        }

        $targetSubject = $check['subject'];
        $startKey = $check['object'] . '|' . $check['relation'];

        /** @var array<int, array{object: string, relation: string}> $queue */
        $queue = [['object' => $check['object'], 'relation' => $check['relation']]];
        /** @var array<string, bool> $visited */
        $visited = [$startKey => true];

        $cycleDetected = false;
        $hops = 0;

        while ($queue !== [] && $hops < self::MAX_REBAC_HOPS) {
            $current = array_shift($queue);
            $hops++;

            $lookupKey = $current['object'] . '|' . $current['relation'];
            $subjects = $adjacency[$lookupKey] ?? [];

            foreach ($subjects as $subject) {
                if ($subject === $targetSubject) {
                    return [
                        'decision' => 'allow',
                        'cycle_detected' => $cycleDetected,
                        'hops' => $hops,
                        'visited_nodes' => count($visited),
                    ];
                }

                // Expand Zanzibar userset reference (e.g. "group:finance#member")
                $hashPos = strpos($subject, '#');
                if ($hashPos !== false) {
                    $refObj = substr($subject, 0, $hashPos);
                    $refRel = substr($subject, $hashPos + 1);
                    if ($refObj !== '' && $refRel !== '') {
                        $nextKey = $refObj . '|' . $refRel;
                        if (isset($visited[$nextKey])) {
                            $cycleDetected = true;
                        } else {
                            $visited[$nextKey] = true;
                            $queue[] = ['object' => $refObj, 'relation' => $refRel];
                        }
                    }

                    continue;
                }

                // Expand implicit group membership: (group:x, member, ...)
                $memberKey = $subject . '|member';
                if (isset($adjacency[$memberKey])) {
                    if (isset($visited[$memberKey])) {
                        $cycleDetected = true;
                    } else {
                        $visited[$memberKey] = true;
                        $queue[] = ['object' => $subject, 'relation' => 'member'];
                    }
                }

                // Expand same-relation transitive delegation if present
                if ($current['relation'] !== 'member') {
                    $sameRelKey = $subject . '|' . $current['relation'];
                    if (isset($adjacency[$sameRelKey])) {
                        if (isset($visited[$sameRelKey])) {
                            $cycleDetected = true;
                        } else {
                            $visited[$sameRelKey] = true;
                            $queue[] = ['object' => $subject, 'relation' => $current['relation']];
                        }
                    }
                }
            }
        }

        return [
            'decision' => 'deny',
            'cycle_detected' => $cycleDetected,
            'hops' => $hops,
            'visited_nodes' => count($visited),
        ];
    }

    private function resolvePreviousAuditChecksum(string $tenantId): string
    {
        $recent = $this->repository->listByTenant($tenantId, 1);
        if ($recent !== [] && isset($recent[0]['audit_checksum']) && (string) $recent[0]['audit_checksum'] !== '') {
            return (string) $recent[0]['audit_checksum'];
        }

        return self::GENESIS_AUDIT_HASH;
    }

    private function resolveEncryptionKey(): string
    {
        if (function_exists('config')) {
            try {
                $configured = config('invoise_security.encryption_key');
                if (is_string($configured) && strlen($configured) >= 16) {
                    return $configured;
                }
            } catch (\Throwable) {
                // Fall back to environment variable when running outside full Laravel kernel
            }
        }

        $envKey = getenv('INVOISE_ENCRYPTION_KEY');
        if (is_string($envKey) && strlen($envKey) >= 16) {
            return $envKey;
        }

        return TenantResilienceGuard::resolveSigningSecret();
    }
}
