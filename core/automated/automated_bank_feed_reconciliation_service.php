<?php

declare(strict_types=1);

namespace Core\Automated;


final class AutomatedBankFeedReconciliationService
{
    public const SCOPE_EXECUTE = 'r20:f07:execute';
    public const SCOPE_READ = 'r20:f07:read';

    private ?object $repository;

    private AutomatedBankFeedReconciliationAdapter $adapter;

    private AutomatedBankFeedReconciliationSchema $schema;

    private BankFeedReconciler $reconciler;

    private DurableReconciliationQueue $queue;

    private TenantAuthorizer $authorizer;

    private ChecksumChain $checksumChain;

    private FeatureFlags $flags;

    private TelemetryRingBuffer $telemetry;

    /** @var array<string, array<string, mixed>> */
    private array $recordsById = [];

    /** @var array<string, string> */
    private array $idempotencyIndex = [];

    public function __construct(
        ?object $repository = null,
        ?AutomatedBankFeedReconciliationAdapter $adapter = null,
        ?AutomatedBankFeedReconciliationSchema $schema = null,
        ?BankFeedReconciler $reconciler = null,
        ?DurableReconciliationQueue $queue = null,
        ?TenantAuthorizer $authorizer = null,
        ?ChecksumChain $checksumChain = null,
        ?FeatureFlags $flags = null,
        ?TelemetryRingBuffer $telemetry = null
    ) {
        $this->repository = $repository;
        $this->adapter = $adapter ?? new AutomatedBankFeedReconciliationAdapter();
        $this->schema = $schema ?? new AutomatedBankFeedReconciliationSchema();
        $this->reconciler = $reconciler ?? new BankFeedReconciler();
        $this->queue = $queue ?? new DurableReconciliationQueue();
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->checksumChain = $checksumChain ?? new ChecksumChain();
        $this->flags = $flags ?? new FeatureFlags();
        $this->telemetry = $telemetry ?? new TelemetryRingBuffer();
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function execute(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        array $scopes = []
    ): array {
        $startedAt = microtime(true);
        $this->requireTenantAndIdempotency($tenantId, $idempotencyKey);
        $this->authorizer->assertTenantAccess($tenantId, $tenantId, $scopes, self::SCOPE_EXECUTE);

        $existing = $this->findByIdempotency($tenantId, $idempotencyKey);
        if ($existing !== null) {
            $this->recordTelemetry('execute.replay', $startedAt, false);
            return [
                'status_code' => 200,
                'replayed' => true,
                'degraded' => ($existing['status'] ?? '') === AutomatedBankFeedReconciliationSchema::DEGRADED_FALLBACK,
                'error_code' => array_key_exists('error_code', $existing) ? $existing['error_code'] : null,
                'audit_checksum' => (string) ($existing['audit_checksum'] ?? ''),
                'record' => $existing,
                'reconciliation' => is_array($existing['reconciliation'] ?? null) ? $existing['reconciliation'] : [],
                'event' => is_array($existing['event'] ?? null) ? $existing['event'] : [],
                'telemetry' => $this->telemetry->snapshot(),
            ];
        }

        $validated = $this->schema->validateExecutePayload($payload);
        $reconciliation = $this->reconciler->reconcile(
            $validated['transactions'],
            $validated['invoices'],
            $validated['date_tolerance_days']
        );

        $degraded = false;
        $errorCode = null;
        $dispatchResult = [];

        try {
            $dispatchResult = $this->adapter->dispatchReconciliation(
                $tenantId,
                $validated['target'],
                [
                    'bank_account_id' => $validated['bank_account_id'],
                    'currency' => $validated['currency'],
                    'reconciliation' => $reconciliation,
                ],
                $validated['correlation_id']
            );
        } catch (DomainException $e) {
            if (!$this->isProviderUnavailableException($e)) {
                $this->recordTelemetry('execute.error', $startedAt, true);
                throw $e;
            }

            if (!$this->flags->isEnabled('r20_f07_offline_fallback')) {
                $this->recordTelemetry('execute.unavailable', $startedAt, true);
                throw $e;
            }

            $degraded = true;
            $errorCode = 'OWN20_PROVIDER_UNAVAILABLE';
            $dispatchResult = [
                'provider' => $validated['target'],
                'mode' => 'degraded_fallback',
                'accepted' => false,
                'error_code' => $errorCode,
            ];
        }

        $status = $degraded
            ? AutomatedBankFeedReconciliationSchema::DEGRADED_FALLBACK
            : AutomatedBankFeedReconciliationSchema::RECONCILED;

        $stateId = 'rec_' . bin2hex(random_bytes(12));
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        $checksumInput = [
            'id' => $stateId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'bank_account_id' => $validated['bank_account_id'],
            'currency' => $validated['currency'],
            'status' => $status,
            'reconciliation' => $reconciliation,
            'error_code' => $errorCode,
        ];
        $auditChecksum = $this->checksumChain->compute(ChecksumChain::GENESIS, $checksumInput);

        $event = $this->schema->buildCloudEvent(
            $tenantId,
            $stateId,
            $status,
            [
                'bank_account_id' => $validated['bank_account_id'],
                'currency' => $validated['currency'],
                'status' => $status,
                'degraded' => $degraded,
                'error_code' => $errorCode,
                'reconciliation' => $reconciliation,
            ],
            $auditChecksum
        );

        $record = [
            'id' => $stateId,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'bank_account_id' => $validated['bank_account_id'],
            'currency' => $validated['currency'],
            'target' => $validated['target'],
            'correlation_id' => $validated['correlation_id'],
            'status' => $status,
            'degraded' => $degraded,
            'error_code' => $errorCode,
            'audit_checksum' => $auditChecksum,
            'previous_audit_checksum' => null,
            'reconciliation' => $reconciliation,
            'dispatch' => $dispatchResult,
            'event' => $event,
            'created_at' => $nowIso,
            'updated_at' => $nowIso,
        ];

        $record['payload_json'] = $record;
        $this->saveRecord($record);
        $this->recordTelemetry($degraded ? 'execute.degraded' : 'execute.success', $startedAt, $degraded);

        return [
            'status_code' => 201,
            'replayed' => false,
            'degraded' => $degraded,
            'error_code' => $errorCode,
            'audit_checksum' => $auditChecksum,
            'record' => $record,
            'reconciliation' => $reconciliation,
            'event' => $event,
            'telemetry' => $this->telemetry->snapshot(),
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function schedule(
        string $tenantId,
        string $idempotencyKey,
        array $payload,
        array $scopes = []
    ): array {
        $startedAt = microtime(true);
        $this->requireTenantAndIdempotency($tenantId, $idempotencyKey);
        $this->authorizer->assertTenantAccess($tenantId, $tenantId, $scopes, self::SCOPE_EXECUTE);

        $validated = $this->schema->validateSchedulePayload($payload);
        $result = $this->queue->enqueue(
            $tenantId,
            $idempotencyKey,
            $validated['target'],
            [
                'bank_account_id' => $validated['bank_account_id'],
                'correlation_id' => $validated['correlation_id'],
                'payload' => $validated['payload'],
            ],
            $validated['scheduled_at']
        );

        $deduplicated = $result['deduplicated'];
        $job = $result;

        $this->recordTelemetry('schedule', $startedAt, false);

        return [
            'status_code' => $deduplicated ? 200 : 202,
            'job' => $job,
            'deduplicated' => $deduplicated,
            'queue' => $this->queue->stats(),
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function dispatch(
        string $tenantId,
        array $payload = [],
        array $scopes = []
    ): array {
        $startedAt = microtime(true);
        if (trim($tenantId) === '') {
            throw DomainException::validation('Tenant ID must be a non-empty string.');
        }
        $this->authorizer->assertTenantAccess($tenantId, $tenantId, $scopes, self::SCOPE_EXECUTE);

        $now = microtime(true);
        if (array_key_exists('now', $payload) && (is_float($payload['now']) || is_int($payload['now']))) {
            $now = (float) $payload['now'];
        }

        $limit = 50;
        if (array_key_exists('limit', $payload) && is_int($payload['limit']) && $payload['limit'] > 0) {
            $limit = $payload['limit'];
        }

        $dispatchResult = $this->queue->dispatchDue(
            $now,
            $limit,
            function (array $job): array {
                $jobTenant = is_string($job['tenant_id'] ?? null) ? $job['tenant_id'] : '';
                $jobTarget = is_string($job['target'] ?? null) ? $job['target'] : 'einvoice-svc';
                $jobPayload = is_array($job['payload'] ?? null) ? $job['payload'] : [];
                $correlationId = is_string($jobPayload['correlation_id'] ?? null) ? $jobPayload['correlation_id'] : '';

                return $this->adapter->dispatchReconciliation($jobTenant, $jobTarget, $jobPayload, $correlationId);
            }
        );

        $stats = $this->queue->stats();
        $lagSeconds = round($dispatchResult['max_lag_ms'] / 1000.0, 6);

        $this->recordTelemetry('dispatch', $startedAt, false);

        return [
            'status_code' => 200,
            'metrics' => $dispatchResult,
            'lag_seconds' => $lagSeconds,
            'queue' => $stats,
        ];
    }

    /**
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function getById(string $tenantId, string $id, array $scopes = []): array
    {
        if (trim($tenantId) === '' || trim($id) === '') {
            throw DomainException::validation('Tenant ID and reconciliation ID must be non-empty strings.');
        }

        $this->authorizeReadOrExecute($tenantId, $scopes);

        $record = $this->findById($id);
        if ($record === null) {
            throw DomainException::notFound(sprintf('Reconciliation "%s" not found.', $id));
        }

        if (($record['tenant_id'] ?? '') !== $tenantId) {
            throw DomainException::forbidden('Cross-tenant access denied.');
        }

        return $record;
    }

    /**
     * @param list<string> $scopes
     * @return list<array<string, mixed>>
     */
    public function streamProgress(string $tenantId, string $id, array $scopes = []): array
    {
        $record = $this->getById($tenantId, $id, $scopes);
        $createdAt = is_string($record['created_at'] ?? null) ? $record['created_at'] : gmdate('Y-m-d\TH:i:s\Z');
        $updatedAt = is_string($record['updated_at'] ?? null) ? $record['updated_at'] : $createdAt;
        $finalStatus = is_string($record['status'] ?? null) ? $record['status'] : AutomatedBankFeedReconciliationSchema::RECONCILED;
        $auditChecksum = is_string($record['audit_checksum'] ?? null) ? $record['audit_checksum'] : '';

        return [
            [
                'stage' => 'RECEIVED',
                'progress_percent' => 25,
                'state_id' => $id,
                'tenant_id' => $tenantId,
                'status' => AutomatedBankFeedReconciliationSchema::RECEIVED,
                'timestamp' => $createdAt,
            ],
            [
                'stage' => 'MATCHING',
                'progress_percent' => 50,
                'state_id' => $id,
                'tenant_id' => $tenantId,
                'status' => AutomatedBankFeedReconciliationSchema::RECONCILING,
                'timestamp' => $createdAt,
            ],
            [
                'stage' => 'DISPATCHING',
                'progress_percent' => 75,
                'state_id' => $id,
                'tenant_id' => $tenantId,
                'status' => AutomatedBankFeedReconciliationSchema::RECONCILING,
                'timestamp' => $updatedAt,
            ],
            [
                'stage' => 'COMPLETED',
                'progress_percent' => 100,
                'state_id' => $id,
                'tenant_id' => $tenantId,
                'status' => $finalStatus,
                'audit_checksum' => $auditChecksum,
                'timestamp' => $updatedAt,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $scopes
     * @return array<string, mixed>
     */
    public function transition(
        string $tenantId,
        string $id,
        array $payload,
        array $scopes = []
    ): array {
        $startedAt = microtime(true);
        if (trim($tenantId) === '' || trim($id) === '') {
            throw DomainException::validation('Tenant ID and reconciliation ID must be non-empty strings.');
        }

        $this->authorizer->assertTenantAccess($tenantId, $tenantId, $scopes, self::SCOPE_EXECUTE);

        $record = $this->findById($id);
        if ($record === null) {
            throw DomainException::notFound(sprintf('Reconciliation "%s" not found.', $id));
        }

        if (($record['tenant_id'] ?? '') !== $tenantId) {
            throw DomainException::forbidden('Cross-tenant access denied.');
        }

        $currentStatus = is_string($record['status'] ?? null) ? $record['status'] : '';
        $validated = $this->schema->validateTransitionPayload($payload, $currentStatus);

        $previousChecksum = is_string($record['audit_checksum'] ?? null) && $record['audit_checksum'] !== ''
            ? $record['audit_checksum']
            : ChecksumChain::GENESIS;
        $nowIso = gmdate('Y-m-d\TH:i:s\Z');

        $newChecksum = $this->checksumChain->compute(
            $previousChecksum,
            [
                'id' => $id,
                'tenant_id' => $tenantId,
                'previous_status' => $currentStatus,
                'status' => $validated['target_status'],
                'reason' => $validated['reason'],
                'updated_at' => $nowIso,
            ]
        );

        $event = $this->schema->buildCloudEvent(
            $tenantId,
            $id,
            $validated['target_status'],
            [
                'previous_status' => $currentStatus,
                'status' => $validated['target_status'],
                'reason' => $validated['reason'],
                'correlation_id' => $validated['correlation_id'],
            ],
            $newChecksum
        );

        $record['previous_status'] = $currentStatus;
        $record['status'] = $validated['target_status'];
        $record['transition_reason'] = $validated['reason'];
        $record['previous_audit_checksum'] = $previousChecksum;
        $record['audit_checksum'] = $newChecksum;
        $record['event'] = $event;
        $record['updated_at'] = $nowIso;

        $record['payload_json'] = $record;
        $this->saveRecord($record);
        $this->recordTelemetry('transition', $startedAt, false);

        return [
            'status_code' => 200,
            'record' => $record,
            'audit_checksum' => $newChecksum,
            'previous_audit_checksum' => $previousChecksum,
            'event' => $event,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function healthz(): array
    {
        $adapterHealth = $this->adapter->probeHealth();

        return [
            'status' => $adapterHealth['status'],
            'service' => 'r20-f07-automated-bank-feed-reconciliation',
            'adapter' => $adapterHealth,
            'queue' => $this->queue->stats(),
            'telemetry' => $this->telemetry->snapshot(),
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    private function requireTenantAndIdempotency(string $tenantId, string $idempotencyKey): void
    {
        if (trim($tenantId) === '') {
            throw DomainException::validation('Tenant ID must be a non-empty string.');
        }
        if (trim($idempotencyKey) === '') {
            throw DomainException::validation('Idempotency key must be a non-empty string.');
        }
    }

    /**
     * @param list<string> $scopes
     */
    private function authorizeReadOrExecute(string $tenantId, array $scopes): void
    {
        if (in_array(self::SCOPE_READ, $scopes, true)) {
            $this->authorizer->assertTenantAccess($tenantId, $tenantId, $scopes, self::SCOPE_READ);
            return;
        }

        $this->authorizer->assertTenantAccess($tenantId, $tenantId, $scopes, self::SCOPE_EXECUTE);
    }

    private function isProviderUnavailableException(DomainException $exception): bool
    {
        if ($exception->httpStatus() === 503 || $exception->errorCode() === 'OWN20_PROVIDER_UNAVAILABLE') {
            return true;
        }

        return str_contains($exception->getMessage(), 'OWN20_PROVIDER_UNAVAILABLE');
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findByIdempotency(string $tenantId, string $idempotencyKey): ?array
    {
        if ($this->repository !== null && method_exists($this->repository, 'findByIdempotencyKey')) {
            $found = $this->repository->findByIdempotencyKey($tenantId, $idempotencyKey);
            return is_array($found) ? $found : null;
        }

        $compositeKey = $tenantId . '::' . $idempotencyKey;
        if (!array_key_exists($compositeKey, $this->idempotencyIndex)) {
            return null;
        }

        $id = $this->idempotencyIndex[$compositeKey];
        return array_key_exists($id, $this->recordsById) ? $this->recordsById[$id] : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findById(string $id): ?array
    {
        if ($this->repository !== null && method_exists($this->repository, 'findById')) {
            $found = $this->repository->findById($id);
            return is_array($found) ? $found : null;
        }

        return array_key_exists($id, $this->recordsById) ? $this->recordsById[$id] : null;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function saveRecord(array $record): void
    {
        if ($this->repository !== null && method_exists($this->repository, 'save')) {
            $this->repository->save($record);
            return;
        }

        $id = (string) $record['id'];
        $tenantId = (string) $record['tenant_id'];
        $idempotencyKey = (string) ($record['idempotency_key'] ?? '');

        $this->recordsById[$id] = $record;
        if ($idempotencyKey !== '') {
            $this->idempotencyIndex[$tenantId . '::' . $idempotencyKey] = $id;
        }
    }

    private function recordTelemetry(string $operation, float $startedAt, bool $success): void
    {
        $durationMs = (microtime(true) - $startedAt) * 1000.0;
        $this->telemetry->record($operation, $durationMs, $success);
    }
}
