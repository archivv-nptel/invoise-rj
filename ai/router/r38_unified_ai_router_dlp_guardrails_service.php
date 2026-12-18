<?php

declare(strict_types=1);

namespace Ai\Router;

use App\Repositories\AiRoutingTraceF10Repository;
use DateTimeImmutable;
use DateTimeInterface;
use DateTimeZone;

final class R38UnifiedAiRouterDlpGuardrailsService
{
    public const DEGRADED_FALLBACK_SLA_MS = 500.0;

    private ParetoModelRouter $router;

    private DlpGuardrailScanner $dlpScanner;

    private ChecksumChain $checksumChain;

    private TenantAuthorizer $authorizer;

    private R38UnifiedAiRouterDlpGuardrailsSchema $schema;

    private R38UnifiedAiRouterDlpGuardrailsAdapter $adapter;

    private ?AiRoutingTraceF10Repository $repository;

    /** @var array<string, array{id: string, tenant_id: string, idempotency_key: string, status: string, payload: array<string, mixed>, audit_checksum: string}> */
    private array $memoryStoreById = [];

    /** @var array<string, string> */
    private array $memoryIdempotencyIndex = [];

    /** @var array<string, string> */
    private array $memoryLastChecksumByTenant = [];

    public function __construct(
        ?ParetoModelRouter $router = null,
        ?DlpGuardrailScanner $dlpScanner = null,
        ?ChecksumChain $checksumChain = null,
        ?TenantAuthorizer $authorizer = null,
        ?R38UnifiedAiRouterDlpGuardrailsSchema $schema = null,
        ?R38UnifiedAiRouterDlpGuardrailsAdapter $adapter = null,
        ?AiRoutingTraceF10Repository $repository = null
    ) {
        $this->router = $router ?? new ParetoModelRouter();
        $this->dlpScanner = $dlpScanner ?? new DlpGuardrailScanner();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->schema = $schema ?? new R38UnifiedAiRouterDlpGuardrailsSchema();
        $this->adapter = $adapter ?? new R38UnifiedAiRouterDlpGuardrailsAdapter();
        $this->repository = $repository;
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        return [
            'status' => 'ok',
            'feature' => 'R20-F10',
            'service' => 'r38-unified-ai-router-dlp-guardrails',
            'contract' => R38UnifiedAiRouterDlpGuardrailsSchema::CONTRACT_ID,
            'schema' => R38UnifiedAiRouterDlpGuardrailsSchema::CONTRACT_SCHEMA,
            'standalone_mode' => $this->adapter->isStandaloneMode(),
            'circuit_state' => $this->adapter->getCircuitState(),
            'sla_targets' => [
                'router_overhead_p99_ms' => ParetoModelRouter::SLA_P99_OVERHEAD_MS,
                'degraded_fallback_ms' => self::DEGRADED_FALLBACK_SLA_MS,
            ],
            'timestamp' => (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DateTimeInterface::ATOM),
        ];
    }

    /**
     * Routes an OpenAI-compatible completion request through DLP guardrails and Pareto model selection.
     *
     * @param list<string> $grantedScopes
     * @param array<string, mixed> $payload
     * @return array{http_status: int, replayed: bool, data: array<string, mixed>}
     */
    public function routeCompletion(
        ?string $rawTenantId,
        array $grantedScopes,
        ?string $rawIdempotencyKey,
        array $payload
    ): array {
        $tenantId = $this->authorizer->validateTenantId($rawTenantId);
        $this->authorizer->assertScope($grantedScopes, TenantAuthorizer::SCOPE_EXECUTE);

        $idempotencyKey = trim((string) ($rawIdempotencyKey ?? ''));
        if ($idempotencyKey === '' || strlen($idempotencyKey) > 128 || preg_match('/[\r\n]/', $idempotencyKey) === 1) {
            throw new DomainException(
                'Missing or invalid Idempotency-Key header.',
                'INVALID_IDEMPOTENCY_KEY',
                400
            );
        }

        $normalized = $this->schema->validateRouteRequest($payload);
        $requestFingerprint = $this->checksumChain->hashPayload($normalized);

        $existing = $this->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $existingFingerprint = isset($existing['payload']['request_fingerprint']) && is_string($existing['payload']['request_fingerprint'])
                ? $existing['payload']['request_fingerprint']
                : '';

            if (!hash_equals($existingFingerprint, $requestFingerprint)) {
                throw new DomainException(
                    'Idempotency-Key was already used with a different request payload.',
                    'IDEMPOTENCY_CONFLICT',
                    409,
                    ['idempotency_key' => $idempotencyKey]
                );
            }

            $replayedData = $existing['payload'];
            $replayedData['replayed'] = true;

            return [
                'http_status' => 200,
                'replayed' => true,
                'data' => $replayedData,
            ];
        }

        $traceId = 'r20f10_' . substr(hash('sha256', $tenantId . ':' . $idempotencyKey . ':' . $requestFingerprint), 0, 24);
        $previousChecksum = $this->getLatestChecksumForTenant($tenantId);

        // Step 1: DLP Guardrail scan & redaction
        $dlpResult = $this->dlpScanner->scanMessages($normalized['messages'], $normalized['dlp_policy']);

        $status = R38UnifiedAiRouterDlpGuardrailsSchema::STATE_RECEIVED;
        /** @var array<string, mixed>|null $routingDecision */
        $routingDecision = null;
        /** @var array<string, mixed>|null $completion */
        $completion = null;
        /** @var array<string, mixed>|null $fallbackInfo */
        $fallbackInfo = null;

        if ($dlpResult['blocked']) {
            $status = R38UnifiedAiRouterDlpGuardrailsSchema::STATE_BLOCKED_DLP;
        } else {
            // Step 2: Pareto cost-latency-quality model selection (<10ms P99 SLA)
            $routingDecision = $this->router->select($normalized['routing']);

            // Step 3: Upstream or standalone dispatch with [SES-2] deterministic degraded fallback (<500ms)
            try {
                $completion = $this->adapter->dispatch(
                    $routingDecision['selected_model'],
                    $dlpResult['redacted_messages'],
                    $normalized['temperature'],
                    $normalized['max_tokens'],
                    [
                        'X-Tenant-Id' => $tenantId,
                        'Idempotency-Key' => $idempotencyKey,
                    ],
                    $normalized['simulate_upstream_failure']
                );
                $status = R38UnifiedAiRouterDlpGuardrailsSchema::STATE_ROUTED;
            } catch (DomainException $e) {
                $fallbackStartNs = hrtime(true);
                $fallback = $this->buildDeterministicDegradedFallback(
                    $traceId,
                    $dlpResult['redacted_messages'],
                    $e->getErrorCode()
                );
                $fallbackElapsedMs = round((hrtime(true) - $fallbackStartNs) / 1_000_000.0, 4);

                $completion = $fallback['completion'];
                $fallbackInfo = [
                    'activated' => true,
                    'reason' => $e->getErrorCode(),
                    'fallback_model' => $fallback['fallback_model'],
                    'fallback_elapsed_ms' => $fallbackElapsedMs,
                    'fallback_sla_ms' => self::DEGRADED_FALLBACK_SLA_MS,
                    'fallback_sla_met' => $fallbackElapsedMs < self::DEGRADED_FALLBACK_SLA_MS,
                ];
                $status = R38UnifiedAiRouterDlpGuardrailsSchema::STATE_DEGRADED_FALLBACK;
            }
        }

        $traceCore = [
            'id' => $traceId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'contract' => R38UnifiedAiRouterDlpGuardrailsSchema::CONTRACT_ID,
            'schema' => R38UnifiedAiRouterDlpGuardrailsSchema::CONTRACT_SCHEMA,
            'status' => $status,
            'request_fingerprint' => $requestFingerprint,
            'dlp' => [
                'policy' => $dlpResult['policy'],
                'blocked' => $dlpResult['blocked'],
                'block_reason' => $dlpResult['block_reason'],
                'total_findings' => $dlpResult['total_findings'],
                'findings' => $dlpResult['findings'],
                'redacted_messages' => $dlpResult['redacted_messages'],
            ],
            'routing' => $routingDecision,
            'completion' => $completion,
            'degraded_fallback' => $fallbackInfo,
            'previous_checksum' => $previousChecksum ?? ChecksumChain::GENESIS_HASH,
        ];

        $auditChecksum = $this->checksumChain->computeChainChecksum($traceCore, $previousChecksum);

        $cloudEvent = $this->schema->buildCloudEvent(
            $traceId,
            $tenantId,
            $status,
            $auditChecksum,
            [
                'selected_model' => $routingDecision !== null ? ($routingDecision['selected_model']['id'] ?? null) : null,
                'dlp_findings_count' => $dlpResult['total_findings'],
                'dlp_blocked' => $dlpResult['blocked'],
                'degraded_fallback' => $fallbackInfo !== null,
            ]
        );

        $persistedPayload = array_merge($traceCore, [
            'audit_checksum' => $auditChecksum,
            'cloud_event' => $cloudEvent,
            'replayed' => false,
        ]);

        $this->persistTrace($traceId, $tenantId, $idempotencyKey, $status, $persistedPayload, $auditChecksum);

        return [
            'http_status' => 201,
            'replayed' => false,
            'data' => $persistedPayload,
        ];
    }

    /**
     * Retrieves a routing trace by ID with [SES-1] RBAC & cross-tenant IDOR protection.
     *
     * @param list<string> $grantedScopes
     * @return array<string, mixed>
     */
    public function getById(?string $rawTenantId, array $grantedScopes, string $traceId): array
    {
        $tenantId = $this->authorizer->validateTenantId($rawTenantId);
        $this->authorizer->assertScope($grantedScopes, TenantAuthorizer::SCOPE_READ);

        $record = $this->findById($traceId);
        if ($record === null) {
            throw new DomainException(
                'AI routing trace not found.',
                'TRACE_NOT_FOUND',
                404,
                ['id' => $traceId]
            );
        }

        $this->authorizer->assertTenantOwnership($tenantId, $record['tenant_id']);

        return $record['payload'];
    }

    /**
     * @param list<array<string, mixed>> $redactedMessages
     * @return array{fallback_model: string, completion: array<string, mixed>}
     */
    private function buildDeterministicDegradedFallback(
        string $traceId,
        array $redactedMessages,
        string $reasonCode
    ): array {
        $fallbackModel = 'deterministic-fallback-v1';
        $messageCount = count($redactedMessages);

        return [
            'fallback_model' => $fallbackModel,
            'completion' => [
                'id' => 'chatcmpl-fallback-' . substr($traceId, -12),
                'object' => 'chat.completion',
                'model' => $fallbackModel,
                'provider' => 'local-degraded-fallback',
                'degraded' => true,
                'reason' => $reasonCode,
                'choices' => [
                    [
                        'index' => 0,
                        'message' => [
                            'role' => 'assistant',
                            'content' => sprintf(
                                'Deterministic degraded fallback response (%s): %d sanitized message(s) acknowledged.',
                                $reasonCode,
                                $messageCount
                            ),
                        ],
                        'finish_reason' => 'stop',
                    ],
                ],
                'usage' => [
                    'prompt_tokens' => 0,
                    'completion_tokens' => 0,
                    'total_tokens' => 0,
                ],
            ],
        ];
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload: array<string, mixed>, audit_checksum: string}|null
     */
    private function findByTenantAndIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey);
        }

        $composite = $tenantId . '::' . $idempotencyKey;
        if (!isset($this->memoryIdempotencyIndex[$composite])) {
            return null;
        }

        $id = $this->memoryIdempotencyIndex[$composite];

        return $this->memoryStoreById[$id] ?? null;
    }

    /**
     * @return array{id: string, tenant_id: string, idempotency_key: string, status: string, payload: array<string, mixed>, audit_checksum: string}|null
     */
    private function findById(string $traceId): ?array
    {
        if ($this->repository !== null) {
            return $this->repository->findById($traceId);
        }

        return $this->memoryStoreById[$traceId] ?? null;
    }

    private function getLatestChecksumForTenant(string $tenantId): ?string
    {
        if ($this->repository !== null) {
            return $this->repository->findLatestChecksumForTenant($tenantId);
        }

        return $this->memoryLastChecksumByTenant[$tenantId] ?? null;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function persistTrace(
        string $id,
        string $tenantId,
        string $idempotencyKey,
        string $status,
        array $payload,
        string $auditChecksum
    ): void {
        if ($this->repository !== null) {
            $this->repository->createTrace($id, $tenantId, $idempotencyKey, $status, $payload, $auditChecksum);

            return;
        }

        $this->memoryStoreById[$id] = [
            'id' => $id,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'status' => $status,
            'payload' => $payload,
            'audit_checksum' => $auditChecksum,
        ];
        $this->memoryIdempotencyIndex[$tenantId . '::' . $idempotencyKey] = $id;
        $this->memoryLastChecksumByTenant[$tenantId] = $auditChecksum;
    }
}
