<?php

declare(strict_types=1);

namespace App\Production\Batch1\Services;

use App\Production\Batch1\Repositories\F05ClientPaymentPortalRepository;
use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F05: Client Self-Service Payment Portals.
 *
 * Policy, governance, and cryptographic verification engine providing:
 *  - Acyclic policy DAG validation via Kahn's topological sort (400 CYCLIC_GRAPH_REJECTED)
 *  - AES-256-GCM payment token vaulting bound to tenant_id AAD (zero plaintext secret leakage)
 *  - Tamper-evident HMAC-SHA256 audit chain across portal state transitions
 *  - Per-tenant degraded fallback, rate limiting (429), and CloudEvents 1.0 envelopes
 *  - Server-measured latency_ms, idempotency replay, optimistic locking, and immutable quota ledger
 */
final class F05ClientPaymentPortalService
{
    public const FEATURE_ID = 'R20-F05';

    public const EVENT_TYPE = 'com.meridian.r20.client_self_service_payment_portals.v1';

    public const EVENT_SOURCE = '/invoise/r20/f05/client-self-service-payment-portals';

    public const GENESIS_CHAIN_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    /** @var array<int, string> */
    private const SENSITIVE_SINGLE_FIELDS = [
        'payment_method_token',
        'card_token',
        'gateway_secret',
        'client_secret',
        'bank_account_token',
    ];

    /** @var array<int, string> */
    private const SENSITIVE_LIST_FIELDS = [
        'payment_method_tokens',
        'payment_tokens',
    ];

    /** @var array<int, string> */
    private const SUPPORTED_PAYMENT_METHODS = [
        'card',
        'ach',
        'sepa_debit',
        'wire',
        'apple_pay',
        'google_pay',
    ];

    /** @var array<int, string> */
    private const DEGRADED_SAFE_METHODS = [
        'card',
        'ach',
    ];

    public function __construct(
        private readonly F05ClientPaymentPortalRepository $repository = new F05ClientPaymentPortalRepository(),
        private readonly TenantResilienceGuard $resilienceGuard = new TenantResilienceGuard(),
    ) {
    }

    public function resilienceGuard(): TenantResilienceGuard
    {
        return $this->resilienceGuard;
    }

    public function setTenantDegraded(string $tenantId, bool $degraded): void
    {
        $this->resilienceGuard->setTenantDegraded($tenantId, $degraded);
    }

    public function getConsumedQuotaUnits(string $tenantId): int
    {
        return $this->repository->getConsumedQuotaUnits($tenantId);
    }

    /**
     * Creates a new client self-service payment portal or replays an idempotent execution.
     *
     * @param  array<string, mixed>  $input
     * @return array{status_code: int, response: array<string, mixed>}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $input,
    ): array {
        $startedAtNs = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            return [
                'status_code' => 200,
                'response' => [
                    'feature_id' => self::FEATURE_ID,
                    'event_type' => self::EVENT_TYPE,
                    'idempotent_replay' => true,
                    'latency_ms' => $this->elapsedMs($startedAtNs),
                    'data' => $existing,
                ],
            ];
        }

        $signingSecret = $this->resolveSigningSecret();
        $validated = $this->validateAndNormalizeInput($input, requireClientId: true);
        $topologicalOrder = TenantResilienceGuard::validateAcyclicDag($validated['policy_graph']);

        $degraded = $this->resilienceGuard->isTenantDegraded($principal->tenantId);
        $status = $degraded ? 'degraded_active' : 'active';
        $effectiveMethods = $this->resolveEffectiveMethods($validated['allowed_methods'], $degraded);

        $vaultedTokens = $this->vaultSensitiveTokens($input, $principal->tenantId, $signingSecret);
        $sanitizedPayload = $this->buildSanitizedPayload($validated, $vaultedTokens);

        $recordId = 'f05_' . bin2hex(random_bytes(12));
        $previousChainHash = $this->resolveLatestTenantChainHash($principal->tenantId);
        $auditChain = $this->buildAuditChainEntry(
            tenantId: $principal->tenantId,
            recordId: $recordId,
            version: 1,
            sequence: 1,
            transition: 'portal_created',
            previousChainHash: $previousChainHash,
            topologicalOrder: $topologicalOrder,
            vaultedTokens: $vaultedTokens,
            status: $status,
            signingSecret: $signingSecret,
        );

        $policyEvaluation = [
            'acyclic_verified' => true,
            'node_count' => count($topologicalOrder),
            'edge_count' => $this->countEdges($validated['policy_graph']),
            'topological_order' => $topologicalOrder,
            'policy_decision' => $degraded ? 'RESTRICTED_DEGRADED' : 'ALLOW',
            'effective_allowed_methods' => $effectiveMethods,
            'degraded_mode_guard' => $degraded ? 'verified_low_risk_methods_only' : 'standard_policy_enforcement',
        ];

        $eventData = [
            'portal_id' => $recordId,
            'client_id' => $validated['client_id'],
            'portal_name' => $validated['portal_name'],
            'currency' => $validated['currency'],
            'status' => $status,
            'version' => 1,
            'degraded_fallback_used' => $degraded,
            'policy_decision' => $policyEvaluation['policy_decision'],
            'vaulted_token_count' => count($vaultedTokens),
            'chain_hash' => $auditChain['chain_hash'],
        ];

        $cloudEvent = TenantResilienceGuard::buildCloudEvent(
            eventType: self::EVENT_TYPE,
            source: self::EVENT_SOURCE,
            tenantId: $principal->tenantId,
            subjectId: $recordId,
            data: $eventData,
            signingSecret: $signingSecret,
        );

        $latencyMs = $this->elapsedMs($startedAtNs);
        $result = [
            'portal_id' => $recordId,
            'client_id' => $validated['client_id'],
            'portal_name' => $validated['portal_name'],
            'currency' => $validated['currency'],
            'max_payment_amount_cents' => $validated['max_payment_amount_cents'],
            'policy_evaluation' => $policyEvaluation,
            'vaulted_payment_methods' => $vaultedTokens,
            'audit_chain' => $auditChain,
            'cloud_event' => $cloudEvent,
        ];

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
            payload: $sanitizedPayload,
            result: $result,
            auditChecksum: $auditChain['chain_hash'],
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        return [
            'status_code' => 201,
            'response' => [
                'feature_id' => self::FEATURE_ID,
                'event_type' => self::EVENT_TYPE,
                'idempotent_replay' => false,
                'latency_ms' => $latencyMs,
                'data' => $record,
            ],
        ];
    }

    /**
     * Lists active (non-deleted) payment portals for the authenticated tenant.
     *
     * @return array<string, mixed>
     */
    public function listPortals(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        $startedAtNs = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $records = $this->repository->listByTenant($principal->tenantId, $limit);

        return [
            'feature_id' => self::FEATURE_ID,
            'event_type' => self::EVENT_TYPE,
            'tenant_id' => $principal->tenantId,
            'count' => count($records),
            'consumed_quota_units' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
            'latency_ms' => $this->elapsedMs($startedAtNs),
            'data' => $records,
        ];
    }

    /**
     * Retrieves a single active payment portal scoped to the authenticated tenant.
     *
     * @return array<string, mixed>
     */
    public function getPortal(AuthenticatedPrincipal $principal, string $id): array
    {
        $startedAtNs = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $record = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($record === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Client payment portal not found or already deleted.',
                retryable: false,
            );
        }

        return [
            'feature_id' => self::FEATURE_ID,
            'event_type' => self::EVENT_TYPE,
            'latency_ms' => $this->elapsedMs($startedAtNs),
            'data' => $record,
        ];
    }

    /**
     * Updates a portal with optimistic locking, DAG re-validation, token re-vaulting, and audit chain extension.
     *
     * @param  array<string, mixed>  $input
     * @return array<string, mixed>
     */
    public function updatePortal(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $input,
    ): array {
        $startedAtNs = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Client payment portal not found or already deleted.',
                retryable: false,
            );
        }

        $signingSecret = $this->resolveSigningSecret();
        $existingPayload = is_array($existing['payload'] ?? null) ? $existing['payload'] : [];
        $mergedInput = array_merge($existingPayload, $input);

        $validated = $this->validateAndNormalizeInput($mergedInput, requireClientId: true);
        $topologicalOrder = TenantResilienceGuard::validateAcyclicDag($validated['policy_graph']);

        $degraded = $this->resilienceGuard->isTenantDegraded($principal->tenantId);
        $status = $degraded ? 'degraded_active' : 'active';
        $effectiveMethods = $this->resolveEffectiveMethods($validated['allowed_methods'], $degraded);

        $newVaultedTokens = $this->vaultSensitiveTokens($input, $principal->tenantId, $signingSecret);
        $existingVaulted = is_array($existingPayload['vaulted_payment_methods'] ?? null)
            ? $existingPayload['vaulted_payment_methods']
            : [];
        $vaultedTokens = $newVaultedTokens !== [] ? $newVaultedTokens : $existingVaulted;
        $sanitizedPayload = $this->buildSanitizedPayload($validated, $vaultedTokens);

        $existingResult = is_array($existing['result'] ?? null) ? $existing['result'] : [];
        $existingChain = is_array($existingResult['audit_chain'] ?? null) ? $existingResult['audit_chain'] : [];
        $previousChainHash = is_string($existingChain['chain_hash'] ?? null)
            ? $existingChain['chain_hash']
            : (string) $existing['audit_checksum'];
        $previousSequence = is_int($existingChain['sequence'] ?? null)
            ? $existingChain['sequence']
            : (int) $existing['version'];

        $nextVersion = $expectedVersion + 1;
        $auditChain = $this->buildAuditChainEntry(
            tenantId: $principal->tenantId,
            recordId: $id,
            version: $nextVersion,
            sequence: $previousSequence + 1,
            transition: 'portal_updated',
            previousChainHash: $previousChainHash,
            topologicalOrder: $topologicalOrder,
            vaultedTokens: $vaultedTokens,
            status: $status,
            signingSecret: $signingSecret,
        );

        $policyEvaluation = [
            'acyclic_verified' => true,
            'node_count' => count($topologicalOrder),
            'edge_count' => $this->countEdges($validated['policy_graph']),
            'topological_order' => $topologicalOrder,
            'policy_decision' => $degraded ? 'RESTRICTED_DEGRADED' : 'ALLOW',
            'effective_allowed_methods' => $effectiveMethods,
            'degraded_mode_guard' => $degraded ? 'verified_low_risk_methods_only' : 'standard_policy_enforcement',
        ];

        $eventData = [
            'portal_id' => $id,
            'client_id' => $validated['client_id'],
            'portal_name' => $validated['portal_name'],
            'currency' => $validated['currency'],
            'status' => $status,
            'version' => $nextVersion,
            'degraded_fallback_used' => $degraded,
            'policy_decision' => $policyEvaluation['policy_decision'],
            'vaulted_token_count' => count($vaultedTokens),
            'previous_chain_hash' => $previousChainHash,
            'chain_hash' => $auditChain['chain_hash'],
        ];

        $cloudEvent = TenantResilienceGuard::buildCloudEvent(
            eventType: self::EVENT_TYPE,
            source: self::EVENT_SOURCE,
            tenantId: $principal->tenantId,
            subjectId: $id,
            data: $eventData,
            signingSecret: $signingSecret,
        );

        $latencyMs = $this->elapsedMs($startedAtNs);
        $result = [
            'portal_id' => $id,
            'client_id' => $validated['client_id'],
            'portal_name' => $validated['portal_name'],
            'currency' => $validated['currency'],
            'max_payment_amount_cents' => $validated['max_payment_amount_cents'],
            'policy_evaluation' => $policyEvaluation,
            'vaulted_payment_methods' => $vaultedTokens,
            'audit_chain' => $auditChain,
            'cloud_event' => $cloudEvent,
        ];

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $status,
            payload: $sanitizedPayload,
            result: $result,
            auditChecksum: $auditChain['chain_hash'],
            latencyMs: $latencyMs,
        );

        return [
            'feature_id' => self::FEATURE_ID,
            'event_type' => self::EVENT_TYPE,
            'latency_ms' => $latencyMs,
            'data' => $updated,
        ];
    }

    /**
     * Soft-deletes a portal trace only without refunding immutable quota ledger entries.
     *
     * @return array<string, mixed>
     */
    public function deletePortal(AuthenticatedPrincipal $principal, string $id): array
    {
        $startedAtNs = hrtime(true);
        $this->resilienceGuard->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id, includeDeleted: false);
        if ($existing === null) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Client payment portal not found or already deleted.',
                retryable: false,
            );
        }

        $signingSecret = $this->resolveSigningSecret();
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(
                404,
                'RECORD_NOT_FOUND',
                'Client payment portal not found or already deleted.',
                retryable: false,
            );
        }

        $existingResult = is_array($existing['result'] ?? null) ? $existing['result'] : [];
        $existingChain = is_array($existingResult['audit_chain'] ?? null) ? $existingResult['audit_chain'] : [];
        $previousChainHash = is_string($existingChain['chain_hash'] ?? null)
            ? $existingChain['chain_hash']
            : (string) $existing['audit_checksum'];
        $previousSequence = is_int($existingChain['sequence'] ?? null)
            ? $existingChain['sequence']
            : (int) $existing['version'];

        $auditChain = $this->buildAuditChainEntry(
            tenantId: $principal->tenantId,
            recordId: $id,
            version: (int) $existing['version'],
            sequence: $previousSequence + 1,
            transition: 'portal_soft_deleted',
            previousChainHash: $previousChainHash,
            topologicalOrder: [],
            vaultedTokens: [],
            status: 'deleted',
            signingSecret: $signingSecret,
        );

        $cloudEvent = TenantResilienceGuard::buildCloudEvent(
            eventType: self::EVENT_TYPE,
            source: self::EVENT_SOURCE,
            tenantId: $principal->tenantId,
            subjectId: $id,
            data: [
                'portal_id' => $id,
                'status' => 'deleted',
                'quota_refunded' => false,
                'previous_chain_hash' => $previousChainHash,
                'chain_hash' => $auditChain['chain_hash'],
            ],
            signingSecret: $signingSecret,
        );

        return [
            'feature_id' => self::FEATURE_ID,
            'event_type' => self::EVENT_TYPE,
            'id' => $id,
            'tenant_id' => $principal->tenantId,
            'deleted' => true,
            'quota_refunded' => false,
            'consumed_quota_units' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
            'audit_chain' => $auditChain,
            'cloud_event' => $cloudEvent,
            'latency_ms' => $this->elapsedMs($startedAtNs),
        ];
    }

    /**
     * Verifies cryptographic tamper-evidence for a portal record's audit chain link.
     *
     * @param  array<string, mixed>  $record
     */
    public function verifyRecordAuditChain(array $record, string $expectedPreviousChainHash): bool
    {
        $signingSecret = $this->resolveSigningSecret();
        $result = is_array($record['result'] ?? null) ? $record['result'] : [];
        $chain = is_array($result['audit_chain'] ?? null) ? $result['audit_chain'] : [];
        $policyEval = is_array($result['policy_evaluation'] ?? null) ? $result['policy_evaluation'] : [];
        $vaulted = is_array($result['vaulted_payment_methods'] ?? null) ? $result['vaulted_payment_methods'] : [];

        $recordedPrev = is_string($chain['previous_chain_hash'] ?? null) ? $chain['previous_chain_hash'] : '';
        $recordedHash = is_string($chain['chain_hash'] ?? null) ? $chain['chain_hash'] : '';
        $transition = is_string($chain['transition'] ?? null) ? $chain['transition'] : '';
        $sequence = is_int($chain['sequence'] ?? null) ? $chain['sequence'] : 0;

        if ($recordedPrev === '' || $recordedHash === '' || ! hash_equals($expectedPreviousChainHash, $recordedPrev)) {
            return false;
        }

        $topologicalOrder = is_array($policyEval['topological_order'] ?? null) ? $policyEval['topological_order'] : [];
        $recomputed = $this->buildAuditChainEntry(
            tenantId: (string) ($record['tenant_id'] ?? ''),
            recordId: (string) ($record['id'] ?? ''),
            version: (int) ($record['version'] ?? 0),
            sequence: $sequence,
            transition: $transition,
            previousChainHash: $recordedPrev,
            topologicalOrder: array_values(array_map('strval', $topologicalOrder)),
            vaultedTokens: $vaulted,
            status: (string) ($record['status'] ?? ''),
            signingSecret: $signingSecret,
        );

        return hash_equals($recomputed['chain_hash'], $recordedHash);
    }

    /**
     * @param  array<string, mixed>  $input
     * @return array{
     *     client_id: string,
     *     portal_name: string,
     *     currency: string,
     *     max_payment_amount_cents: int,
     *     allowed_methods: array<int, string>,
     *     policy_graph: array<string, array<int, string>>
     * }
     */
    private function validateAndNormalizeInput(array $input, bool $requireClientId): array
    {
        $rawClientId = $input['client_id'] ?? null;
        if ($requireClientId && (! is_string($rawClientId) || trim($rawClientId) === '')) {
            throw new ProdFeatureException(
                400,
                'INVALID_CLIENT_ID',
                'Non-empty string client_id is required.',
                retryable: false,
            );
        }
        $clientId = is_string($rawClientId) ? trim($rawClientId) : '';

        $rawPortalName = $input['portal_name'] ?? 'Client Self-Service Payment Portal';
        if (! is_string($rawPortalName) || trim($rawPortalName) === '') {
            throw new ProdFeatureException(
                400,
                'INVALID_PORTAL_NAME',
                'portal_name must be a non-empty string.',
                retryable: false,
            );
        }
        $portalName = trim($rawPortalName);

        $rawCurrency = $input['currency'] ?? 'USD';
        if (! is_string($rawCurrency) || preg_match('/^[A-Za-z]{3}$/', trim($rawCurrency)) !== 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_CURRENCY',
                'currency must be a 3-letter ISO-4217 code.',
                retryable: false,
            );
        }
        $currency = strtoupper(trim($rawCurrency));

        $rawMaxCents = $input['max_payment_amount_cents'] ?? 1000000;
        if (! is_int($rawMaxCents) && ! (is_string($rawMaxCents) && ctype_digit($rawMaxCents))) {
            throw new ProdFeatureException(
                400,
                'INVALID_PAYMENT_LIMIT',
                'max_payment_amount_cents must be a positive integer.',
                retryable: false,
            );
        }
        $maxCents = (int) $rawMaxCents;
        if ($maxCents < 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_PAYMENT_LIMIT',
                'max_payment_amount_cents must be >= 1.',
                retryable: false,
            );
        }

        $allowedMethods = $this->normalizeAllowedMethods($input['allowed_methods'] ?? ['card', 'ach']);
        $rawGraph = $input['policy_graph'] ?? ($input['policy_dag'] ?? null);
        $policyGraph = $this->normalizePolicyGraph($rawGraph);

        return [
            'client_id' => $clientId,
            'portal_name' => $portalName,
            'currency' => $currency,
            'max_payment_amount_cents' => $maxCents,
            'allowed_methods' => $allowedMethods,
            'policy_graph' => $policyGraph,
        ];
    }

    /**
     * @param  mixed  $rawMethods
     * @return array<int, string>
     */
    private function normalizeAllowedMethods(mixed $rawMethods): array
    {
        if (! is_array($rawMethods) || $rawMethods === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_PAYMENT_METHODS',
                'allowed_methods must be a non-empty list of supported payment methods.',
                retryable: false,
            );
        }

        $normalized = [];
        foreach ($rawMethods as $method) {
            if (! is_string($method)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_PAYMENT_METHODS',
                    'Each entry in allowed_methods must be a string.',
                    retryable: false,
                );
            }
            $m = strtolower(trim($method));
            if (! in_array($m, self::SUPPORTED_PAYMENT_METHODS, true)) {
                throw new ProdFeatureException(
                    400,
                    'UNSUPPORTED_PAYMENT_METHOD',
                    sprintf('Unsupported payment method "%s".', $m),
                    retryable: false,
                );
            }
            if (! in_array($m, $normalized, true)) {
                $normalized[] = $m;
            }
        }

        return $normalized;
    }

    /**
     * @param  mixed  $rawGraph
     * @return array<string, array<int, string>>
     */
    private function normalizePolicyGraph(mixed $rawGraph): array
    {
        if ($rawGraph === null) {
            return [
                'authenticate_client' => ['verify_invoice_ownership', 'check_rate_policy'],
                'verify_invoice_ownership' => ['evaluate_payment_limits'],
                'check_rate_policy' => ['evaluate_payment_limits'],
                'evaluate_payment_limits' => ['authorize_payment_method'],
                'authorize_payment_method' => ['settle_payment'],
                'settle_payment' => [],
            ];
        }

        if (! is_array($rawGraph) || $rawGraph === []) {
            throw new ProdFeatureException(
                400,
                'INVALID_POLICY_GRAPH',
                'policy_graph must be a non-empty adjacency map of policy rule nodes.',
                retryable: false,
            );
        }

        $normalized = [];
        foreach ($rawGraph as $node => $targets) {
            if (! is_string($node) || trim($node) === '') {
                throw new ProdFeatureException(
                    400,
                    'INVALID_POLICY_GRAPH',
                    'All policy_graph node keys must be non-empty strings.',
                    retryable: false,
                );
            }
            if (! is_array($targets)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_POLICY_GRAPH',
                    sprintf('policy_graph edges for node "%s" must be an array.', $node),
                    retryable: false,
                );
            }

            $edgeList = [];
            foreach ($targets as $target) {
                if (! is_string($target) || trim($target) === '') {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_POLICY_GRAPH',
                        sprintf('All target edges from node "%s" must be non-empty strings.', $node),
                        retryable: false,
                    );
                }
                $edgeList[] = trim($target);
            }
            $normalized[trim($node)] = $edgeList;
        }

        return $normalized;
    }

    /**
     * Encrypts all sensitive payment-method references/tokens using AES-256-GCM bound to tenant_id AAD.
     *
     * @param  array<string, mixed>  $input
     * @return array<int, array<string, mixed>>
     */
    private function vaultSensitiveTokens(array $input, string $tenantId, string $signingSecret): array
    {
        $vaulted = [];

        foreach (self::SENSITIVE_SINGLE_FIELDS as $field) {
            $value = $input[$field] ?? null;
            if ($value === null || $value === '') {
                continue;
            }
            if (! is_string($value)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_PAYMENT_TOKEN',
                    sprintf('Field "%s" must be a non-empty string.', $field),
                    retryable: false,
                );
            }
            $trimmed = trim($value);
            if ($trimmed === '') {
                continue;
            }
            $vaulted[] = $this->encryptTokenEntry($field, $trimmed, $tenantId, $signingSecret);
        }

        foreach (self::SENSITIVE_LIST_FIELDS as $field) {
            $list = $input[$field] ?? null;
            if ($list === null) {
                continue;
            }
            if (! is_array($list)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_PAYMENT_TOKEN',
                    sprintf('Field "%s" must be an array of token strings.', $field),
                    retryable: false,
                );
            }
            foreach ($list as $idx => $token) {
                if (! is_string($token) || trim($token) === '') {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_PAYMENT_TOKEN',
                        sprintf('Entry %s in "%s" must be a non-empty string.', (string) $idx, $field),
                        retryable: false,
                    );
                }
                $vaulted[] = $this->encryptTokenEntry(
                    $field . '[' . (string) $idx . ']',
                    trim($token),
                    $tenantId,
                    $signingSecret,
                );
            }
        }

        return $vaulted;
    }

    /**
     * @return array<string, mixed>
     */
    private function encryptTokenEntry(
        string $field,
        string $plaintextToken,
        string $tenantId,
        string $signingSecret,
    ): array {
        $envelope = InvoiseCrypto::encryptAes256Gcm($plaintextToken, $signingSecret, $tenantId);
        $fingerprint = InvoiseCrypto::pseudonymize($tenantId . ':' . $plaintextToken, $signingSecret);

        return [
            'field' => $field,
            'algorithm' => 'AES-256-GCM',
            'aad_tenant_bound' => true,
            'token_fingerprint' => $fingerprint,
            'encrypted_envelope' => $envelope,
        ];
    }

    /**
     * Builds the persistence-safe sanitized payload with zero plaintext secrets.
     *
     * @param  array{
     *     client_id: string,
     *     portal_name: string,
     *     currency: string,
     *     max_payment_amount_cents: int,
     *     allowed_methods: array<int, string>,
     *     policy_graph: array<string, array<int, string>>
     * }  $validated
     * @param  array<int, array<string, mixed>>  $vaultedTokens
     * @return array<string, mixed>
     */
    private function buildSanitizedPayload(array $validated, array $vaultedTokens): array
    {
        return [
            'client_id' => $validated['client_id'],
            'portal_name' => $validated['portal_name'],
            'currency' => $validated['currency'],
            'max_payment_amount_cents' => $validated['max_payment_amount_cents'],
            'allowed_methods' => $validated['allowed_methods'],
            'policy_graph' => $validated['policy_graph'],
            'vaulted_payment_methods' => $vaultedTokens,
        ];
    }

    /**
     * @param  array<int, string>  $allowedMethods
     * @return array<int, string>
     */
    private function resolveEffectiveMethods(array $allowedMethods, bool $degraded): array
    {
        if (! $degraded) {
            return $allowedMethods;
        }

        $safe = array_values(array_intersect($allowedMethods, self::DEGRADED_SAFE_METHODS));

        return $safe !== [] ? $safe : ['card'];
    }

    /**
     * @param  array<string, array<int, string>>  $policyGraph
     */
    private function countEdges(array $policyGraph): int
    {
        $edges = 0;
        foreach ($policyGraph as $targets) {
            $edges += count($targets);
        }

        return $edges;
    }

    private function resolveLatestTenantChainHash(string $tenantId): string
    {
        $recent = $this->repository->listByTenant($tenantId, 1);
        if ($recent === []) {
            return self::GENESIS_CHAIN_HASH;
        }

        $latest = $recent[0];
        $result = is_array($latest['result'] ?? null) ? $latest['result'] : [];
        $chain = is_array($result['audit_chain'] ?? null) ? $result['audit_chain'] : [];
        if (is_string($chain['chain_hash'] ?? null) && $chain['chain_hash'] !== '') {
            return $chain['chain_hash'];
        }

        return is_string($latest['audit_checksum'] ?? null) && $latest['audit_checksum'] !== ''
            ? $latest['audit_checksum']
            : self::GENESIS_CHAIN_HASH;
    }

    /**
     * @param  array<int, string>  $topologicalOrder
     * @param  array<int, array<string, mixed>>  $vaultedTokens
     * @return array{
     *     algorithm: string,
     *     sequence: int,
     *     transition: string,
     *     previous_chain_hash: string,
     *     chain_hash: string,
     *     verified: bool
     * }
     */
    private function buildAuditChainEntry(
        string $tenantId,
        string $recordId,
        int $version,
        int $sequence,
        string $transition,
        string $previousChainHash,
        array $topologicalOrder,
        array $vaultedTokens,
        string $status,
        string $signingSecret,
    ): array {
        $chainMaterial = [
            'feature_id' => self::FEATURE_ID,
            'tenant_id' => $tenantId,
            'record_id' => $recordId,
            'version' => $version,
            'sequence' => $sequence,
            'transition' => $transition,
            'previous_chain_hash' => $previousChainHash,
            'policy_order_sha256' => InvoiseCrypto::sha256Hex(json_encode($topologicalOrder, JSON_THROW_ON_ERROR)),
            'vault_digest_sha256' => InvoiseCrypto::canonicalPayloadChecksum(['vaulted' => $vaultedTokens]),
            'status' => $status,
        ];

        $chainHash = InvoiseCrypto::canonicalPayloadChecksum($chainMaterial, $signingSecret);

        return [
            'algorithm' => 'HMAC-SHA256',
            'sequence' => $sequence,
            'transition' => $transition,
            'previous_chain_hash' => $previousChainHash,
            'chain_hash' => $chainHash,
            'verified' => true,
        ];
    }

    private function resolveSigningSecret(): string
    {
        try {
            return TenantResilienceGuard::resolveSigningSecret();
        } catch (ProdFeatureException $e) {
            throw $e;
        } catch (\Throwable) {
            $envSecret = getenv('INVOISE_SIGNING_SECRET');
            if (is_string($envSecret) && strlen($envSecret) >= 16) {
                return $envSecret;
            }

            throw new ProdFeatureException(
                500,
                'SIGNING_SECRET_UNCONFIGURED',
                'Validated INVOISE_SIGNING_SECRET (>= 16 bytes) must be configured in environment.',
                retryable: false,
            );
        }
    }

    private function elapsedMs(int $startedAtNs): int
    {
        return max(0, (int) round((hrtime(true) - $startedAtNs) / 1_000_000));
    }
}
