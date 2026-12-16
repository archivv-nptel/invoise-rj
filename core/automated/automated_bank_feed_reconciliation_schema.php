<?php

declare(strict_types=1);

namespace Core\Automated;


final class AutomatedBankFeedReconciliationSchema
{
    public const RECEIVED = 'RECEIVED';
    public const SCHEDULED = 'SCHEDULED';
    public const RECONCILING = 'RECONCILING';
    public const RECONCILED = 'RECONCILED';
    public const DEGRADED_FALLBACK = 'DEGRADED_FALLBACK';
    public const DEAD_LETTERED = 'DEAD_LETTERED';
    public const FAILED = 'FAILED';

    public const CLOUD_EVENT_SPEC_VERSION = '1.0';
    public const CLOUD_EVENT_TYPE = 'com.meridian.r20.automated_bank_feed_reconciliation.v1';
    public const CLOUD_EVENT_SOURCE = '/invoise-rj/r20-f07';
    public const CLOUD_EVENT_DATA_CONTENT_TYPE = 'application/json';

    /** @var array<string, list<string>> */
    public const VALID_TRANSITIONS = [
        self::RECEIVED => [
            self::SCHEDULED,
            self::RECONCILING,
            self::RECONCILED,
            self::DEGRADED_FALLBACK,
            self::FAILED,
        ],
        self::SCHEDULED => [
            self::RECONCILING,
            self::RECONCILED,
            self::DEGRADED_FALLBACK,
            self::DEAD_LETTERED,
            self::FAILED,
        ],
        self::RECONCILING => [
            self::RECONCILED,
            self::DEGRADED_FALLBACK,
            self::DEAD_LETTERED,
            self::FAILED,
        ],
        self::DEGRADED_FALLBACK => [
            self::SCHEDULED,
            self::RECONCILING,
            self::RECONCILED,
            self::DEAD_LETTERED,
            self::FAILED,
        ],
        self::FAILED => [
            self::SCHEDULED,
            self::RECONCILING,
            self::DEAD_LETTERED,
        ],
        self::DEAD_LETTERED => [
            self::SCHEDULED,
            self::RECONCILING,
        ],
        self::RECONCILED => [],
    ];

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     bank_account_id: string,
     *     currency: string,
     *     transactions: list<array{id: string, amount_cents: int, currency: string, reference: string, booked_at: string}>,
     *     invoices: list<array{id: string, invoice_number: string, amount_cents: int, currency: string, issued_at: string}>,
     *     target: string,
     *     correlation_id: string,
     *     date_tolerance_days: int
     * }
     */
    public function validateExecutePayload(array $payload): array
    {
        $bankAccountId = $this->requireNonEmptyString($payload, 'bank_account_id');
        $currency = $this->requireCurrencyCode($payload, 'currency');

        if (!array_key_exists('transactions', $payload) || !is_array($payload['transactions']) || !array_is_list($payload['transactions']) || count($payload['transactions']) === 0) {
            throw DomainException::validation('Field "transactions" must be a non-empty list.');
        }

        $transactions = [];
        foreach ($payload['transactions'] as $index => $item) {
            if (!is_array($item)) {
                throw DomainException::validation(sprintf('Transaction at index %d must be an object.', $index));
            }
            $transactions[] = [
                'id' => $this->requireNonEmptyString($item, 'id', sprintf('transactions[%d].id', $index)),
                'amount_cents' => $this->requireInt($item, 'amount_cents', sprintf('transactions[%d].amount_cents', $index)),
                'currency' => $this->requireCurrencyCode($item, 'currency', sprintf('transactions[%d].currency', $index)),
                'reference' => $this->requireString($item, 'reference', sprintf('transactions[%d].reference', $index)),
                'booked_at' => $this->requireNonEmptyString($item, 'booked_at', sprintf('transactions[%d].booked_at', $index)),
            ];
        }

        if (!array_key_exists('invoices', $payload) || !is_array($payload['invoices']) || !array_is_list($payload['invoices'])) {
            throw DomainException::validation('Field "invoices" must be a list.');
        }

        $invoices = [];
        foreach ($payload['invoices'] as $index => $item) {
            if (!is_array($item)) {
                throw DomainException::validation(sprintf('Invoice at index %d must be an object.', $index));
            }
            $invoices[] = [
                'id' => $this->requireNonEmptyString($item, 'id', sprintf('invoices[%d].id', $index)),
                'invoice_number' => $this->requireNonEmptyString($item, 'invoice_number', sprintf('invoices[%d].invoice_number', $index)),
                'amount_cents' => $this->requireInt($item, 'amount_cents', sprintf('invoices[%d].amount_cents', $index)),
                'currency' => $this->requireCurrencyCode($item, 'currency', sprintf('invoices[%d].currency', $index)),
                'issued_at' => $this->requireNonEmptyString($item, 'issued_at', sprintf('invoices[%d].issued_at', $index)),
            ];
        }

        $target = 'einvoice-svc';
        if (array_key_exists('target', $payload)) {
            if (!is_string($payload['target']) || trim($payload['target']) === '') {
                throw DomainException::validation('Field "target" must be a non-empty string.');
            }
            $target = trim($payload['target']);
        }

        $correlationId = $this->optionalCorrelationId($payload);

        $dateToleranceDays = 5;
        if (array_key_exists('date_tolerance_days', $payload)) {
            if (!is_int($payload['date_tolerance_days']) || $payload['date_tolerance_days'] < 0 || $payload['date_tolerance_days'] > 365) {
                throw DomainException::validation('Field "date_tolerance_days" must be an integer between 0 and 365.');
            }
            $dateToleranceDays = $payload['date_tolerance_days'];
        }

        return [
            'bank_account_id' => $bankAccountId,
            'currency' => $currency,
            'transactions' => $transactions,
            'invoices' => $invoices,
            'target' => $target,
            'correlation_id' => $correlationId,
            'date_tolerance_days' => $dateToleranceDays,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     target: string,
     *     bank_account_id: string,
     *     scheduled_at: float,
     *     payload: array<string, mixed>,
     *     correlation_id: string
     * }
     */
    public function validateSchedulePayload(array $payload): array
    {
        $target = $this->requireNonEmptyString($payload, 'target');
        $bankAccountId = $this->requireNonEmptyString($payload, 'bank_account_id');

        $scheduledAt = microtime(true);
        if (array_key_exists('scheduled_at', $payload)) {
            if (!is_float($payload['scheduled_at']) && !is_int($payload['scheduled_at'])) {
                throw DomainException::validation('Field "scheduled_at" must be a numeric timestamp.');
            }
            $scheduledAt = (float) $payload['scheduled_at'];
            if ($scheduledAt < 0.0) {
                throw DomainException::validation('Field "scheduled_at" must be non-negative.');
            }
        }

        $jobPayload = [];
        if (array_key_exists('payload', $payload)) {
            if (!is_array($payload['payload'])) {
                throw DomainException::validation('Field "payload" must be an array.');
            }
            $jobPayload = $payload['payload'];
        }

        $correlationId = $this->optionalCorrelationId($payload);

        return [
            'target' => $target,
            'bank_account_id' => $bankAccountId,
            'scheduled_at' => $scheduledAt,
            'payload' => $jobPayload,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     target_status: string,
     *     reason: string,
     *     correlation_id: string
     * }
     */
    public function validateTransitionPayload(array $payload, string $currentStatus): array
    {
        if (!array_key_exists($currentStatus, self::VALID_TRANSITIONS)) {
            throw DomainException::validation(sprintf('Unknown current status "%s".', $currentStatus));
        }

        $targetStatus = $this->requireNonEmptyString($payload, 'target_status');
        $allowedTargets = self::VALID_TRANSITIONS[$currentStatus];

        if (!in_array($targetStatus, $allowedTargets, true)) {
            throw DomainException::validation(
                sprintf('Invalid transition from "%s" to "%s".', $currentStatus, $targetStatus)
            );
        }

        $reason = '';
        if (array_key_exists('reason', $payload)) {
            if (!is_string($payload['reason'])) {
                throw DomainException::validation('Field "reason" must be a string.');
            }
            $reason = trim($payload['reason']);
        }

        $correlationId = $this->optionalCorrelationId($payload);

        return [
            'target_status' => $targetStatus,
            'reason' => $reason,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array{
     *     specversion: string,
     *     type: string,
     *     source: string,
     *     id: string,
     *     time: string,
     *     datacontenttype: string,
     *     subject: string,
     *     tenantid: string,
     *     auditchecksum: string,
     *     data: array<string, mixed>
     * }
     */
    public function buildCloudEvent(
        string $tenantId,
        string $stateId,
        string $status,
        array $data,
        string $auditChecksum
    ): array {
        $eventData = $data;
        if (!array_key_exists('status', $eventData)) {
            $eventData['status'] = $status;
        }

        return [
            'specversion' => self::CLOUD_EVENT_SPEC_VERSION,
            'type' => self::CLOUD_EVENT_TYPE,
            'source' => self::CLOUD_EVENT_SOURCE,
            'id' => 'evt_' . bin2hex(random_bytes(16)),
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'datacontenttype' => self::CLOUD_EVENT_DATA_CONTENT_TYPE,
            'subject' => $stateId,
            'tenantid' => $tenantId,
            'auditchecksum' => $auditChecksum,
            'data' => $eventData,
        ];
    }

    /**
     * @param array<string, mixed> $source
     */
    private function requireNonEmptyString(array $source, string $key, ?string $label = null): string
    {
        $fieldLabel = $label ?? $key;
        if (!array_key_exists($key, $source) || !is_string($source[$key]) || trim($source[$key]) === '') {
            throw DomainException::validation(sprintf('Field "%s" must be a non-empty string.', $fieldLabel));
        }

        return trim($source[$key]);
    }

    /**
     * @param array<string, mixed> $source
     */
    private function requireString(array $source, string $key, ?string $label = null): string
    {
        $fieldLabel = $label ?? $key;
        if (!array_key_exists($key, $source) || !is_string($source[$key])) {
            throw DomainException::validation(sprintf('Field "%s" must be a string.', $fieldLabel));
        }

        return $source[$key];
    }

    /**
     * @param array<string, mixed> $source
     */
    private function requireInt(array $source, string $key, ?string $label = null): int
    {
        $fieldLabel = $label ?? $key;
        if (!array_key_exists($key, $source) || !is_int($source[$key])) {
            throw DomainException::validation(sprintf('Field "%s" must be an integer.', $fieldLabel));
        }

        return $source[$key];
    }

    /**
     * @param array<string, mixed> $source
     */
    private function requireCurrencyCode(array $source, string $key, ?string $label = null): string
    {
        $fieldLabel = $label ?? $key;
        $value = $this->requireNonEmptyString($source, $key, $fieldLabel);
        if (preg_match('/^[A-Z]{3}$/', $value) !== 1) {
            throw DomainException::validation(sprintf('Field "%s" must be a 3-letter uppercase ISO currency code.', $fieldLabel));
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function optionalCorrelationId(array $payload): string
    {
        if (!array_key_exists('correlation_id', $payload)) {
            return '';
        }
        if (!is_string($payload['correlation_id'])) {
            throw DomainException::validation('Field "correlation_id" must be a string.');
        }

        $correlationId = $payload['correlation_id'];
        if (str_contains($correlationId, "\r") || str_contains($correlationId, "\n")) {
            throw DomainException::validation('Field "correlation_id" must not contain CR or LF characters.');
        }
        if (strlen($correlationId) > 128) {
            throw DomainException::validation('Field "correlation_id" must not exceed 128 characters.');
        }

        return trim($correlationId);
    }
}
