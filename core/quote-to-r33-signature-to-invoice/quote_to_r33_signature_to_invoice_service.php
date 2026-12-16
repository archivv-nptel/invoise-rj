<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class QuoteToR33SignatureToInvoiceService
{
    private const MAX_IDEMPOTENCY_KEY_LENGTH = 128;

    private ?object $repository;
    private QuoteToR33SignatureToInvoiceAdapter $adapter;
    private QuoteToR33SignatureToInvoiceSchema $schema;
    private CostBasedQueryPlanner $planner;
    private ReciprocalRankFusion $rrf;
    private CursorPaginator $paginator;
    private TenantAuthorizer $authorizer;
    private ChecksumChain $checksumChain;
    private FeatureFlags $flags;
    private TelemetryRingBuffer $telemetry;

    /** @var array<string, array<string, mixed>> */
    private array $memoryStore = [];

    /** @var array<string, string> */
    private array $memoryIdempotencyIndex = [];

    public function __construct(
        ?object $repository = null,
        ?QuoteToR33SignatureToInvoiceAdapter $adapter = null,
        ?QuoteToR33SignatureToInvoiceSchema $schema = null,
        ?CostBasedQueryPlanner $planner = null,
        ?ReciprocalRankFusion $rrf = null,
        ?CursorPaginator $paginator = null,
        ?TenantAuthorizer $authorizer = null,
        ?ChecksumChain $checksumChain = null,
        ?FeatureFlags $flags = null,
        ?TelemetryRingBuffer $telemetry = null,
    ) {
        $this->repository = $repository;
        $this->adapter = $adapter ?? new QuoteToR33SignatureToInvoiceAdapter(['standalone_mode' => true]);
        $this->schema = $schema ?? new QuoteToR33SignatureToInvoiceSchema();
        $this->planner = $planner ?? new CostBasedQueryPlanner();
        $this->rrf = $rrf ?? new ReciprocalRankFusion();
        $this->paginator = $paginator ?? new CursorPaginator();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->flags = $flags ?? new FeatureFlags();
        $this->telemetry = $telemetry ?? new TelemetryRingBuffer();
    }

    /**
     * Execute Quote-to-R33-Signature-to-Invoice workflow with idempotency, BCMath precision,
     * federated query planning, R22 bitmap filtering, RRF fusion, and SES-2 degraded fallback.
     *
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function execute(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        array $scopes = [],
        bool $simulateDegraded = false,
    ): array {
        $startNs = hrtime(true);

        $normalizedTenant = $this->authorizer->normalizeTenantId($tenantId);
        $this->authorizer->assertTenantAccess($normalizedTenant, $normalizedTenant, $scopes, 'r20:f06:execute');

        $normalizedKey = $this->validateIdempotencyKey($idempotencyKey);

        $existing = $this->repoFindByIdempotencyKey($normalizedTenant, $normalizedKey);
        if ($existing !== null) {
            $latencyMs = (hrtime(true) - $startNs) / 1_000_000;
            $isDegraded = ($existing['status'] ?? '') === 'DEGRADED_FALLBACK';
            $this->telemetry->record('execute_replay', $latencyMs, $isDegraded, [
                'tenant_id' => $normalizedTenant,
                'state_id' => $existing['id'] ?? '',
            ]);

            return [
                'status_code' => 200,
                'replayed' => true,
                'degraded' => $isDegraded,
                'error_code' => $existing['error_code'] ?? null,
                'record' => $existing,
                'telemetry' => $this->telemetry->snapshot(),
            ];
        }

        $validated = $this->schema->validateExecutePayload($payload);
        /** @var list<array<string, string>> $lineItems */
        $lineItems = $validated['line_items'];
        $totals = $this->computeExactTotals($lineItems);

        /** @var list<string> $sources */
        $sources = $validated['sources'];
        $querySpec = [
            'tenant_id' => $normalizedTenant,
            'sources' => $sources,
            'query_text' => $validated['query_text'],
            'filters' => $validated['filters'],
            'limit' => $validated['limit'],
            'memory_ceiling_bytes' => $validated['memory_ceiling_bytes'],
        ];
        $sourceStats = $this->buildDefaultSourceStats($sources);
        $queryPlan = $this->planner->plan($querySpec, $sourceStats);

        $degraded = false;
        $errorCode = null;
        $status = 'DRAFT_QUOTE';
        /** @var array<string, mixed> $r33Verification */
        $r33Verification = [];
        /** @var list<array<string, mixed>> $federatedItems */
        $federatedItems = [];
        /** @var array<string, mixed> $pagination */
        $pagination = [
            'limit' => $validated['limit'],
            'has_more' => false,
            'next_cursor' => null,
            'total_items' => 0,
        ];

        $correlationId = (string) ($validated['correlation_id'] ?? '');

        try {
            if ($simulateDegraded) {
                throw DomainException::providerUnavailable('Simulated sidecar einvoice-svc outage', [
                    'simulated' => true,
                ]);
            }

            $federatedResponse = $this->adapter->fetchFederatedSources(
                $normalizedTenant,
                $queryPlan,
                $validated,
                $correlationId
            );

            $rawRankedLists = $this->extractRankedLists($federatedResponse);
            /** @var list<int> $allowedDocIds */
            $allowedDocIds = $validated['allowed_doc_ids'];
            $filteredLists = $this->applyRoaringBitmapFilter($rawRankedLists, $allowedDocIds);

            $fused = $this->rrf->fuse($filteredLists, (int) $validated['limit']);
            $paginated = $this->paginator->paginate(
                $fused,
                (int) $validated['limit'],
                $validated['cursor'],
                $normalizedTenant
            );

            $federatedItems = $this->extractPaginatedItems($paginated);
            $pagination = $this->extractPaginationMeta($paginated, (int) $validated['limit'], count($fused));

            $r33Verification = $this->adapter->verifyR33Signature(
                $normalizedTenant,
                (string) $validated['quote_id'],
                $validated['r33_envelope_id'],
                $correlationId
            );

            if ((bool) ($r33Verification['verified'] ?? false)) {
                $status = 'R33_SIGNED';
            } elseif ($validated['r33_envelope_id'] !== null || $validated['r33_signer_email'] !== null) {
                $status = 'PENDING_R33_SIGNATURE';
            } else {
                $status = 'DRAFT_QUOTE';
            }
        } catch (DomainException $e) {
            if ($e->httpStatus() !== 503 || !$this->flags->isEnabled('r20_f06_offline_fallback')) {
                $latencyMs = (hrtime(true) - $startNs) / 1_000_000;
                $this->telemetry->record('execute_failed', $latencyMs, true, [
                    'tenant_id' => $normalizedTenant,
                    'error_code' => $e->errorCode(),
                ]);
                throw $e;
            }

            // [SES-2] Deterministic offline fallback (< 500ms)
            $degraded = true;
            $status = 'DEGRADED_FALLBACK';
            $errorCode = 'OWN20_PROVIDER_UNAVAILABLE';
            $r33Verification = [
                'verified' => false,
                'status' => 'DEGRADED_FALLBACK',
                'error_code' => $errorCode,
                'fallback_reason' => $e->getMessage(),
                'deterministic' => true,
            ];
        }

        $stateId = $this->generateUuidV4();
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        $initialCheckpoint = [
            'sequence' => 1,
            'from_status' => null,
            'to_status' => $status,
            'timestamp' => $nowIso,
            'previous_checksum' => ChecksumChain::GENESIS,
            'reason' => $degraded ? 'SES-2 deterministic degraded fallback' : 'Initial execute',
        ];

        $payloadJson = [
            'schema_version' => QuoteToR33SignatureToInvoiceSchema::SCHEMA_VERSION,
            'quote_id' => $validated['quote_id'],
            'client_id' => $validated['client_id'],
            'currency' => $validated['currency'],
            'line_items' => $lineItems,
            'totals' => $totals,
            'r33_envelope_id' => $validated['r33_envelope_id'],
            'r33_signer_email' => $validated['r33_signer_email'],
            'r33_verification' => $r33Verification,
            'query_plan' => $queryPlan,
            'correlation_id' => $correlationId,
            'checkpoints' => [$initialCheckpoint],
        ];

        $auditChecksum = $this->checksumChain->compute(ChecksumChain::GENESIS, [
            'id' => $stateId,
            'tenant_id' => $normalizedTenant,
            'idempotency_key' => $normalizedKey,
            'quote_id' => $validated['quote_id'],
            'status' => $status,
            'grand_total' => $totals['grand_total'],
            'currency' => $validated['currency'],
        ]);

        $record = [
            'id' => $stateId,
            'table' => 'invoise_rj_core_f06_state_f06',
            'tenant_id' => $normalizedTenant,
            'idempotency_key' => $normalizedKey,
            'quote_id' => $validated['quote_id'],
            'client_id' => $validated['client_id'],
            'currency' => $validated['currency'],
            'subtotal' => $totals['subtotal'],
            'tax_total' => $totals['tax_total'],
            'grand_total' => $totals['grand_total'],
            'status' => $status,
            'error_code' => $errorCode,
            'audit_checksum' => $auditChecksum,
            'payload_json' => $payloadJson,
            'created_at' => $nowIso,
            'updated_at' => $nowIso,
        ];

        $savedRecord = $this->repoSave($record);

        $event = $this->schema->buildCloudEvent(
            $normalizedTenant,
            $stateId,
            $status,
            [
                'quote_id' => $validated['quote_id'],
                'client_id' => $validated['client_id'],
                'currency' => $validated['currency'],
                'grand_total' => $totals['grand_total'],
                'degraded' => $degraded,
                'error_code' => $errorCode,
            ],
            $auditChecksum
        );

        $latencyMs = (hrtime(true) - $startNs) / 1_000_000;
        $this->telemetry->record('execute', $latencyMs, $degraded, [
            'tenant_id' => $normalizedTenant,
            'state_id' => $stateId,
            'status' => $status,
        ]);

        return [
            'status_code' => 201,
            'replayed' => false,
            'degraded' => $degraded,
            'error_code' => $errorCode,
            'record' => $savedRecord,
            'query_plan' => $queryPlan,
            'federated_results' => $federatedItems,
            'pagination' => $pagination,
            'event' => $event,
            'telemetry' => $this->telemetry->snapshot(),
        ];
    }

    /**
     * Read-only federated query across Quote, R33 Signature, and Invoice indices.
     *
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function query(string $tenantId, array $payload, array $scopes = []): array
    {
        $startNs = hrtime(true);

        $normalizedTenant = $this->authorizer->normalizeTenantId($tenantId);
        $requiredScope = $this->resolveQueryScope($scopes);
        $this->authorizer->assertTenantAccess($normalizedTenant, $normalizedTenant, $scopes, $requiredScope);

        $validated = $this->schema->validateQueryPayload($payload);

        /** @var list<string> $sources */
        $sources = $validated['sources'];
        $querySpec = [
            'tenant_id' => $normalizedTenant,
            'sources' => $sources,
            'query_text' => $validated['query_text'],
            'filters' => $validated['filters'],
            'limit' => $validated['limit'],
            'memory_ceiling_bytes' => $validated['memory_ceiling_bytes'],
        ];
        $queryPlan = $this->planner->plan($querySpec, $this->buildDefaultSourceStats($sources));

        $degraded = false;
        $errorCode = null;
        /** @var list<array<string, mixed>> $federatedItems */
        $federatedItems = [];
        /** @var array<string, mixed> $pagination */
        $pagination = [
            'limit' => $validated['limit'],
            'has_more' => false,
            'next_cursor' => null,
            'total_items' => 0,
        ];

        try {
            $federatedResponse = $this->adapter->fetchFederatedSources(
                $normalizedTenant,
                $queryPlan,
                $validated,
                (string) ($validated['correlation_id'] ?? '')
            );

            $rawRankedLists = $this->extractRankedLists($federatedResponse);
            /** @var list<int> $allowedIds */
            $allowedIds = $validated['r22_allowed_ids'];
            $filteredLists = $this->applyRoaringBitmapFilter($rawRankedLists, $allowedIds);

            $fused = $this->rrf->fuse($filteredLists, (int) $validated['limit']);
            $paginated = $this->paginator->paginate(
                $fused,
                (int) $validated['limit'],
                $validated['cursor'],
                $normalizedTenant
            );

            $federatedItems = $this->extractPaginatedItems($paginated);
            $pagination = $this->extractPaginationMeta($paginated, (int) $validated['limit'], count($fused));
        } catch (DomainException $e) {
            if ($e->httpStatus() !== 503 || !$this->flags->isEnabled('r20_f06_offline_fallback')) {
                $latencyMs = (hrtime(true) - $startNs) / 1_000_000;
                $this->telemetry->record('query_failed', $latencyMs, true, [
                    'tenant_id' => $normalizedTenant,
                    'error_code' => $e->errorCode(),
                ]);
                throw $e;
            }

            $degraded = true;
            $errorCode = 'OWN20_PROVIDER_UNAVAILABLE';
        }

        $latencyMs = (hrtime(true) - $startNs) / 1_000_000;
        $this->telemetry->record('query', $latencyMs, $degraded, [
            'tenant_id' => $normalizedTenant,
            'result_count' => count($federatedItems),
        ]);

        return [
            'status_code' => 200,
            'degraded' => $degraded,
            'error_code' => $errorCode,
            'query_plan' => $queryPlan,
            'federated_results' => $federatedItems,
            'pagination' => $pagination,
            'telemetry' => $this->telemetry->snapshot(),
        ];
    }

    /**
     * Produce ordered async progress chunks for Server-Sent Events (SSE) streaming.
     *
     * @param list<string> $scopes
     * @return list<array<string, mixed>>
     */
    public function streamProgress(string $tenantId, string $id, array $scopes = []): array
    {
        $record = $this->getById($tenantId, $id, $scopes);
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');
        $status = (string) ($record['status'] ?? 'DRAFT_QUOTE');
        $checksum = (string) ($record['audit_checksum'] ?? '');
        $normalizedTenant = (string) ($record['tenant_id'] ?? $tenantId);

        return [
            [
                'stage' => 'PLAN_BUILT',
                'progress' => 25,
                'state_id' => $id,
                'tenant_id' => $normalizedTenant,
                'status' => $status,
                'timestamp' => $nowIso,
            ],
            [
                'stage' => 'BITMAP_FILTERED',
                'progress' => 50,
                'state_id' => $id,
                'tenant_id' => $normalizedTenant,
                'status' => $status,
                'timestamp' => $nowIso,
            ],
            [
                'stage' => 'RRF_FUSED',
                'progress' => 75,
                'state_id' => $id,
                'tenant_id' => $normalizedTenant,
                'status' => $status,
                'timestamp' => $nowIso,
            ],
            [
                'stage' => 'COMPLETED',
                'progress' => 100,
                'state_id' => $id,
                'tenant_id' => $normalizedTenant,
                'status' => $status,
                'audit_checksum' => $checksum,
                'timestamp' => $nowIso,
            ],
        ];
    }

    /**
     * Tenant-isolated state lookup with cross-tenant IDOR protection.
     *
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(string $tenantId, string $id, array $scopes = []): array
    {
        $normalizedTenant = $this->authorizer->normalizeTenantId($tenantId);
        $requiredScope = $this->resolveQueryScope($scopes);
        $this->authorizer->assertTenantAccess($normalizedTenant, $normalizedTenant, $scopes, $requiredScope);

        $trimmedId = trim($id);
        if ($trimmedId === '') {
            throw DomainException::validation('State ID must be a non-empty string.', ['field' => 'id']);
        }

        $record = $this->repoFindById($normalizedTenant, $trimmedId);
        if ($record !== null) {
            $recordTenant = (string) ($record['tenant_id'] ?? '');
            $this->authorizer->assertTenantAccess($normalizedTenant, $recordTenant, $scopes, $requiredScope);

            return $record;
        }

        // Check in-memory cross-tenant collision to emit explicit 403 IDOR block when applicable
        if ($this->repository === null && isset($this->memoryStore[$trimmedId])) {
            $ownerTenant = (string) ($this->memoryStore[$trimmedId]['tenant_id'] ?? '');
            $this->authorizer->assertTenantAccess($normalizedTenant, $ownerTenant, $scopes, $requiredScope);
        }

        throw DomainException::notFound(
            sprintf('Quote-to-R33 state "%s" not found.', $trimmedId),
            ['id' => $trimmedId, 'tenant_id' => $normalizedTenant]
        );
    }

    /**
     * Perform a checksummed state transition and append checkpoint to payload_json['checkpoints'].
     *
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function transition(string $tenantId, string $id, array $payload, array $scopes = []): array
    {
        $startNs = hrtime(true);

        $normalizedTenant = $this->authorizer->normalizeTenantId($tenantId);
        $this->authorizer->assertTenantAccess($normalizedTenant, $normalizedTenant, $scopes, 'r20:f06:execute');

        $existing = $this->getById($normalizedTenant, $id, $scopes);
        $currentStatus = (string) ($existing['status'] ?? '');
        $previousChecksum = (string) ($existing['audit_checksum'] ?? ChecksumChain::GENESIS);

        $validated = $this->schema->validateTransitionPayload($payload, $currentStatus);
        $targetStatus = (string) $validated['target_status'];
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        $payloadJson = is_array($existing['payload_json'] ?? null) ? $existing['payload_json'] : [];
        $checkpoints = is_array($payloadJson['checkpoints'] ?? null) ? $payloadJson['checkpoints'] : [];

        $newCheckpoint = [
            'sequence' => count($checkpoints) + 1,
            'from_status' => $currentStatus,
            'to_status' => $targetStatus,
            'timestamp' => $nowIso,
            'r33_signature_hash' => $validated['r33_signature_hash'],
            'invoice_number' => $validated['invoice_number'],
            'reason' => $validated['reason'],
            'previous_checksum' => $previousChecksum,
        ];
        $checkpoints[] = $newCheckpoint;
        $payloadJson['checkpoints'] = $checkpoints;

        if ($validated['r33_signature_hash'] !== null) {
            $payloadJson['r33_signature_hash'] = $validated['r33_signature_hash'];
        }
        if ($validated['invoice_number'] !== null) {
            $payloadJson['invoice_number'] = $validated['invoice_number'];
        }

        $nextChecksum = $this->checksumChain->compute($previousChecksum, [
            'id' => $id,
            'tenant_id' => $normalizedTenant,
            'from_status' => $currentStatus,
            'to_status' => $targetStatus,
            'r33_signature_hash' => $validated['r33_signature_hash'],
            'invoice_number' => $validated['invoice_number'],
            'sequence' => $newCheckpoint['sequence'],
        ]);

        $updatedRecord = $this->repoUpdate($id, [
            'tenant_id' => $normalizedTenant,
            'status' => $targetStatus,
            'error_code' => $targetStatus === 'DEGRADED_FALLBACK' ? 'OWN20_PROVIDER_UNAVAILABLE' : null,
            'audit_checksum' => $nextChecksum,
            'payload_json' => $payloadJson,
            'updated_at' => $nowIso,
        ]);

        $event = $this->schema->buildCloudEvent(
            $normalizedTenant,
            $id,
            $targetStatus,
            [
                'quote_id' => $updatedRecord['quote_id'] ?? ($existing['quote_id'] ?? ''),
                'from_status' => $currentStatus,
                'to_status' => $targetStatus,
                'r33_signature_hash' => $validated['r33_signature_hash'],
                'invoice_number' => $validated['invoice_number'],
            ],
            $nextChecksum
        );

        $latencyMs = (hrtime(true) - $startNs) / 1_000_000;
        $this->telemetry->record('transition', $latencyMs, $targetStatus === 'DEGRADED_FALLBACK', [
            'tenant_id' => $normalizedTenant,
            'state_id' => $id,
            'from_status' => $currentStatus,
            'to_status' => $targetStatus,
        ]);

        return [
            'status_code' => 200,
            'record' => $updatedRecord,
            'event' => $event,
            'telemetry' => $this->telemetry->snapshot(),
        ];
    }

    /**
     * Service + adapter + feature flags + telemetry health snapshot.
     *
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        $adapterHealth = $this->adapter->probeHealth();

        return [
            'status' => $adapterHealth['status'],
            'service' => 'quote-to-r33-signature-to-invoice',
            'schema_version' => QuoteToR33SignatureToInvoiceSchema::SCHEMA_VERSION,
            'adapter' => $adapterHealth,
            'feature_flags' => $this->flags->all(),
            'telemetry' => $this->telemetry->snapshot(),
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /**
     * Compute exact 2-decimal monetary totals using BCMath.
     *
     * @param list<array<string, string>> $lineItems
     * @return array{subtotal: string, tax_total: string, grand_total: string}
     */
    private function computeExactTotals(array $lineItems): array
    {
        $subtotal = '0.000000';
        $taxTotal = '0.000000';

        foreach ($lineItems as $item) {
            $qty = $item['quantity'];
            $price = $item['unit_price'];
            $taxRate = $item['tax_rate'] ?? '0.00';

            $lineSubtotal = bcmul($qty, $price, 6);
            $lineTax = bcdiv(bcmul($lineSubtotal, $taxRate, 6), '100', 6);

            $subtotal = bcadd($subtotal, $lineSubtotal, 6);
            $taxTotal = bcadd($taxTotal, $lineTax, 6);
        }

        $grandTotal = bcadd($subtotal, $taxTotal, 6);

        return [
            'subtotal' => $this->roundBcDecimal($subtotal, 2),
            'tax_total' => $this->roundBcDecimal($taxTotal, 2),
            'grand_total' => $this->roundBcDecimal($grandTotal, 2),
        ];
    }

    private function roundBcDecimal(string $value, int $scale): string
    {
        $isNegative = str_starts_with($value, '-');
        $halfStep = '0.' . str_repeat('0', $scale) . '5';
        $adjusted = $isNegative
            ? bcsub($value, $halfStep, $scale + 2)
            : bcadd($value, $halfStep, $scale + 2);

        return bcadd($adjusted, '0', $scale);
    }

    private function validateIdempotencyKey(string $idempotencyKey): string
    {
        if (preg_match('/[\r\n]/', $idempotencyKey) === 1) {
            throw DomainException::validation(
                'Idempotency key must not contain CR/LF characters.',
                ['field' => 'idempotency_key']
            );
        }

        $trimmed = trim($idempotencyKey);
        if ($trimmed === '' || strlen($trimmed) > self::MAX_IDEMPOTENCY_KEY_LENGTH) {
            throw DomainException::validation(
                sprintf('Idempotency key must be between 1 and %d characters.', self::MAX_IDEMPOTENCY_KEY_LENGTH),
                ['field' => 'idempotency_key']
            );
        }

        return $trimmed;
    }

    /**
     * @param list<string> $scopes
     */
    private function resolveQueryScope(array $scopes): string
    {
        if ($scopes === [] || in_array('r20:f06:query', $scopes, true)) {
            return 'r20:f06:query';
        }

        if (in_array('r20:f06:execute', $scopes, true)) {
            return 'r20:f06:execute';
        }

        return 'r20:f06:query';
    }

    /**
     * @param list<string> $sources
     * @return array<string, array<string, int|float>>
     */
    private function buildDefaultSourceStats(array $sources): array
    {
        $stats = [];
        foreach ($sources as $source) {
            $stats[$source] = [
                'estimated_rows' => 1000,
                'avg_latency_ms' => 15.0,
                'selectivity' => 0.25,
            ];
        }

        return $stats;
    }

    /**
     * @param array<string, mixed> $federatedResponse
     * @return array<string, list<array<string, mixed>>>
     */
    private function extractRankedLists(array $federatedResponse): array
    {
        $raw = $federatedResponse['ranked_lists'] ?? ($federatedResponse['sources'] ?? []);
        if (!is_array($raw)) {
            return [];
        }

        /** @var array<string, list<array<string, mixed>>> $lists */
        $lists = [];
        foreach ($raw as $sourceKey => $items) {
            if (!is_array($items)) {
                continue;
            }
            $normalizedItems = [];
            foreach ($items as $item) {
                if (is_array($item)) {
                    $normalizedItems[] = $item;
                }
            }
            $lists[(string) $sourceKey] = $normalizedItems;
        }

        return $lists;
    }

    /**
     * Intersect candidate document IDs with R22 allowed IDs using RoaringBitmapFilter.
     *
     * @param array<string, list<array<string, mixed>>> $rankedLists
     * @param list<int> $allowedDocIds
     * @return array<string, list<array<string, mixed>>>
     */
    private function applyRoaringBitmapFilter(array $rankedLists, array $allowedDocIds): array
    {
        if ($allowedDocIds === []) {
            return $rankedLists;
        }

        $allowedBitmap = RoaringBitmapFilter::fromIds($allowedDocIds);

        /** @var array<string, list<array<string, mixed>>> $filtered */
        $filtered = [];
        foreach ($rankedLists as $source => $items) {
            $candidateIds = [];
            foreach ($items as $item) {
                $docId = $this->extractNumericDocId($item);
                if ($docId !== null) {
                    $candidateIds[] = $docId;
                }
            }

            $candidateBitmap = RoaringBitmapFilter::fromIds($candidateIds);
            $intersected = $allowedBitmap->intersect($candidateBitmap);

            $kept = [];
            foreach ($items as $item) {
                $docId = $this->extractNumericDocId($item);
                if ($docId !== null && $intersected->contains($docId)) {
                    $kept[] = $item;
                }
            }
            $filtered[$source] = $kept;
        }

        return $filtered;
    }

    /**
     * @param array<string, mixed> $item
     */
    private function extractNumericDocId(array $item): ?int
    {
        if (isset($item['doc_id']) && is_int($item['doc_id']) && $item['doc_id'] >= 0) {
            return $item['doc_id'];
        }

        if (isset($item['id']) && (is_int($item['id']) || (is_string($item['id']) && ctype_digit($item['id'])))) {
            return (int) $item['id'];
        }

        return null;
    }

    /**
     * @param array<string, mixed> $paginated
     * @return list<array<string, mixed>>
     */
    private function extractPaginatedItems(array $paginated): array
    {
        $items = $paginated['items'] ?? ($paginated['data'] ?? []);
        if (!is_array($items)) {
            return [];
        }

        $result = [];
        foreach ($items as $item) {
            if (is_array($item)) {
                $result[] = $item;
            }
        }

        return $result;
    }

    /**
     * @param array<string, mixed> $paginated
     * @return array<string, mixed>
     */
    private function extractPaginationMeta(array $paginated, int $limit, int $totalFused): array
    {
        return [
            'limit' => $limit,
            'has_more' => (bool) ($paginated['has_more'] ?? $paginated['has_next_page'] ?? false),
            'next_cursor' => $paginated['next_cursor'] ?? ($paginated['end_cursor'] ?? null),
            'total_items' => (int) ($paginated['total_items'] ?? $totalFused),
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function repoFindByIdempotencyKey(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null && method_exists($this->repository, 'findByIdempotencyKey')) {
            /** @var array<string, mixed>|null $found */
            $found = $this->repository->findByIdempotencyKey($tenantId, $idempotencyKey);
            return is_array($found) ? $found : null;
        }

        $compositeKey = $tenantId . '|' . $idempotencyKey;
        $recordId = $this->memoryIdempotencyIndex[$compositeKey] ?? null;

        return $recordId !== null ? ($this->memoryStore[$recordId] ?? null) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function repoFindById(string $tenantId, string $id): ?array
    {
        if ($this->repository !== null && method_exists($this->repository, 'findById')) {
            /** @var array<string, mixed>|null $found */
            $found = $this->repository->findById($tenantId, $id);
            return is_array($found) ? $found : null;
        }

        $record = $this->memoryStore[$id] ?? null;
        if ($record !== null && ($record['tenant_id'] ?? '') === $tenantId) {
            return $record;
        }

        return null;
    }

    /**
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    private function repoSave(array $record): array
    {
        if ($this->repository !== null && method_exists($this->repository, 'save')) {
            /** @var array<string, mixed> $saved */
            $saved = $this->repository->save($record);
            return $saved;
        }

        $id = (string) $record['id'];
        $tenantId = (string) $record['tenant_id'];
        $idempotencyKey = (string) $record['idempotency_key'];

        $this->memoryStore[$id] = $record;
        $this->memoryIdempotencyIndex[$tenantId . '|' . $idempotencyKey] = $id;

        return $record;
    }

    /**
     * @param array<string, mixed> $attributes
     * @return array<string, mixed>
     */
    private function repoUpdate(string $id, array $attributes): array
    {
        if ($this->repository !== null && method_exists($this->repository, 'update')) {
            /** @var array<string, mixed> $updated */
            $updated = $this->repository->update($id, $attributes);
            return $updated;
        }

        $existing = $this->memoryStore[$id] ?? [];
        $merged = array_merge($existing, $attributes);
        $this->memoryStore[$id] = $merged;

        return $merged;
    }

    private function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
