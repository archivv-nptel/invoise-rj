<?php

declare(strict_types=1);

namespace Core\Accounting;

final class AccountingSyncXeroQuickbooksTallySchema
{
    public const FEATURE_CODE = 'R20-F08';

    public const CLOUD_EVENT_SPEC_VERSION = '1.0';

    public const CLOUD_EVENT_TYPE = 'com.meridian.r20.accounting_sync_xero_quickbooks_tally.v1';

    public const CLOUD_EVENT_SOURCE = '/invoise-rj/r20-f08';

    public const STATE_RECEIVED = 'RECEIVED';

    public const STATE_ISOLATE_READY = 'ISOLATE_READY';

    public const STATE_SYNCING = 'SYNCING';

    public const STATE_SYNCED = 'SYNCED';

    public const STATE_DEGRADED_FALLBACK = 'DEGRADED_FALLBACK';

    public const STATE_FAILED = 'FAILED';

    /** @var list<string> */
    public const ALL_STATES = [
        self::STATE_RECEIVED,
        self::STATE_ISOLATE_READY,
        self::STATE_SYNCING,
        self::STATE_SYNCED,
        self::STATE_DEGRADED_FALLBACK,
        self::STATE_FAILED,
    ];

    /** @var array<string, list<string>> */
    public const VALID_TRANSITIONS = [
        self::STATE_RECEIVED => [
            self::STATE_ISOLATE_READY,
            self::STATE_DEGRADED_FALLBACK,
            self::STATE_FAILED,
        ],
        self::STATE_ISOLATE_READY => [
            self::STATE_SYNCING,
            self::STATE_DEGRADED_FALLBACK,
            self::STATE_FAILED,
        ],
        self::STATE_SYNCING => [
            self::STATE_SYNCED,
            self::STATE_DEGRADED_FALLBACK,
            self::STATE_FAILED,
        ],
        self::STATE_DEGRADED_FALLBACK => [
            self::STATE_SYNCING,
            self::STATE_SYNCED,
            self::STATE_FAILED,
        ],
        self::STATE_SYNCED => [],
        self::STATE_FAILED => [
            self::STATE_RECEIVED,
        ],
    ];

    public static function isValidState(string $state): bool
    {
        return in_array($state, self::ALL_STATES, true);
    }

    public static function canTransition(string $fromState, string $toState): bool
    {
        if (!isset(self::VALID_TRANSITIONS[$fromState])) {
            return false;
        }

        return in_array($toState, self::VALID_TRANSITIONS[$fromState], true);
    }

    public static function assertValidTransition(string $fromState, string $toState): void
    {
        if (!self::isValidState($toState)) {
            throw DomainException::unprocessable(
                'INVALID_TARGET_STATE',
                sprintf('Unknown accounting sync state "%s".', $toState),
                ['target_status' => $toState, 'valid_states' => self::ALL_STATES]
            );
        }

        if (!self::canTransition($fromState, $toState)) {
            throw DomainException::unprocessable(
                'INVALID_STATE_TRANSITION',
                sprintf('Cannot transition accounting sync state from "%s" to "%s".', $fromState, $toState),
                [
                    'from_status' => $fromState,
                    'target_status' => $toState,
                    'allowed_transitions' => self::VALID_TRANSITIONS[$fromState] ?? [],
                ]
            );
        }
    }

    public static function progressForState(string $state): int
    {
        return match ($state) {
            self::STATE_RECEIVED => 15,
            self::STATE_ISOLATE_READY => 40,
            self::STATE_SYNCING => 75,
            self::STATE_SYNCED, self::STATE_DEGRADED_FALLBACK, self::STATE_FAILED => 100,
            default => 0,
        };
    }

    /**
     * Validate and normalize an execute request payload.
     *
     * @param array<string, mixed> $payload
     *
     * @return array<string, mixed>
     */
    public static function validateExecutePayload(array $payload): array
    {
        $provider = strtolower(trim((string) ($payload['provider'] ?? '')));
        if (!array_key_exists($provider, AbiLensRegistry::LENS_VERSIONS)) {
            throw DomainException::unprocessable(
                'INVALID_PROVIDER',
                'Provider must be one of: xero, quickbooks, tally.',
                ['provider' => $provider]
            );
        }

        $invoiceNumber = trim((string) ($payload['invoice_number'] ?? ''));
        if ($invoiceNumber === '' || strlen($invoiceNumber) > 128) {
            throw DomainException::unprocessable(
                'INVALID_INVOICE_NUMBER',
                'invoice_number is required and must be 1 to 128 characters.'
            );
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? 'USD')));
        if (preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw DomainException::unprocessable(
                'INVALID_CURRENCY',
                'currency must be a valid 3-letter ISO-4217 code.'
            );
        }

        $customerName = trim((string) ($payload['customer_name'] ?? ''));
        if ($customerName === '' || strlen($customerName) > 255) {
            throw DomainException::unprocessable(
                'INVALID_CUSTOMER_NAME',
                'customer_name is required and must be 1 to 255 characters.'
            );
        }

        $rawLines = $payload['lines'] ?? null;
        if (!is_array($rawLines) || $rawLines === []) {
            throw DomainException::unprocessable(
                'INVALID_LINES',
                'lines must be a non-empty list of accounting line items.'
            );
        }

        $normalizedLines = [];
        foreach ($rawLines as $index => $line) {
            if (!is_array($line)) {
                throw DomainException::unprocessable(
                    'INVALID_LINE_ITEM',
                    sprintf('Line item at index %s must be an object.', (string) $index)
                );
            }

            $description = trim((string) ($line['description'] ?? ''));
            $accountCode = trim((string) ($line['account_code'] ?? ''));
            $quantity = isset($line['quantity']) && is_numeric($line['quantity']) ? (float) $line['quantity'] : 0.0;
            $unitAmount = isset($line['unit_amount']) && is_numeric($line['unit_amount']) ? (float) $line['unit_amount'] : -1.0;
            $taxRate = isset($line['tax_rate']) && is_numeric($line['tax_rate']) ? (float) $line['tax_rate'] : 0.0;

            if ($description === '' || $accountCode === '' || $quantity <= 0.0 || $unitAmount < 0.0 || $taxRate < 0.0 || $taxRate > 100.0) {
                throw DomainException::unprocessable(
                    'INVALID_LINE_ITEM',
                    sprintf('Line item at index %s has invalid fields.', (string) $index)
                );
            }

            $normalizedLines[] = [
                'description' => $description,
                'account_code' => $accountCode,
                'quantity' => $quantity,
                'unit_amount' => $unitAmount,
                'tax_rate' => $taxRate,
            ];
        }

        $issueDate = trim((string) ($payload['issue_date'] ?? gmdate('Y-m-d')));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $issueDate) !== 1) {
            throw DomainException::unprocessable('INVALID_ISSUE_DATE', 'issue_date must match YYYY-MM-DD.');
        }

        $dueDate = trim((string) ($payload['due_date'] ?? $issueDate));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $dueDate) !== 1) {
            throw DomainException::unprocessable('INVALID_DUE_DATE', 'due_date must match YYYY-MM-DD.');
        }

        $normalized = [
            'provider' => $provider,
            'lens_version' => isset($payload['lens_version']) && is_string($payload['lens_version']) && trim($payload['lens_version']) !== ''
                ? trim($payload['lens_version'])
                : AbiLensRegistry::LENS_VERSIONS[$provider],
            'invoice_number' => $invoiceNumber,
            'issue_date' => $issueDate,
            'due_date' => $dueDate,
            'currency' => $currency,
            'customer_name' => $customerName,
            'lines' => $normalizedLines,
        ];

        if (isset($payload['simulate_sidecar_failure'])) {
            $normalized['simulate_sidecar_failure'] = (bool) $payload['simulate_sidecar_failure'];
        }
        if (isset($payload['simulate_isolate_crash'])) {
            $normalized['simulate_isolate_crash'] = (bool) $payload['simulate_isolate_crash'];
        }
        if (isset($payload['simulate_cpu_ms']) && is_numeric($payload['simulate_cpu_ms'])) {
            $normalized['simulate_cpu_ms'] = (float) $payload['simulate_cpu_ms'];
        }
        if (isset($payload['simulate_memory_bytes']) && is_numeric($payload['simulate_memory_bytes'])) {
            $normalized['simulate_memory_bytes'] = (int) $payload['simulate_memory_bytes'];
        }
        if (isset($payload['correlation_id']) && is_string($payload['correlation_id'])) {
            $normalized['correlation_id'] = $payload['correlation_id'];
        }

        return $normalized;
    }

    /**
     * Build a CloudEvents 1.0 compliant envelope.
     *
     * @param array<string, mixed> $data
     *
     * @return array<string, mixed>
     */
    public static function buildCloudEvent(
        string $eventId,
        string $subject,
        string $tenantId,
        array $data,
        ?string $occurredAt = null
    ): array {
        return [
            'specversion' => self::CLOUD_EVENT_SPEC_VERSION,
            'id' => $eventId,
            'source' => self::CLOUD_EVENT_SOURCE,
            'type' => self::CLOUD_EVENT_TYPE,
            'datacontenttype' => 'application/json',
            'subject' => $subject,
            'time' => $occurredAt ?? gmdate('Y-m-d\TH:i:s\Z'),
            'tenantid' => $tenantId,
            'data' => $data,
        ];
    }
}
