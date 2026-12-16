<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class QuoteToR33SignatureToInvoiceSchema
{
    public const SCHEMA_VERSION = '2.0.0';
    public const EVENT_TYPE = 'com.meridian.r20.quote_to_r33_signature_to_invoice.v1';
    public const EVENT_SOURCE = '/invoise-rj/r20-f06';

    public const MAX_LIMIT = 200;
    public const DEFAULT_LIMIT = 25;

    /** @var list<string> */
    public const ALLOWED_STATUSES = [
        'DRAFT_QUOTE',
        'PENDING_R33_SIGNATURE',
        'R33_SIGNED',
        'INVOICE_ISSUED',
        'DEGRADED_FALLBACK',
        'FAILED',
    ];

    /** @var array<string, list<string>> */
    public const VALID_TRANSITIONS = [
        'DRAFT_QUOTE' => ['PENDING_R33_SIGNATURE', 'R33_SIGNED', 'DEGRADED_FALLBACK', 'FAILED'],
        'PENDING_R33_SIGNATURE' => ['R33_SIGNED', 'DEGRADED_FALLBACK', 'FAILED'],
        'R33_SIGNED' => ['INVOICE_ISSUED', 'DEGRADED_FALLBACK', 'FAILED'],
        'DEGRADED_FALLBACK' => ['PENDING_R33_SIGNATURE', 'R33_SIGNED', 'INVOICE_ISSUED', 'FAILED'],
        'INVOICE_ISSUED' => [],
        'FAILED' => ['DRAFT_QUOTE'],
    ];

    /** @var list<string> */
    public const DEFAULT_SOURCES = [
        'quotes_index',
        'r33_envelopes',
        'invoice_ledger',
    ];

    /**
     * Validate and normalize an execute payload.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateExecutePayload(array $payload): array
    {
        /** @var array<string, string> $errors */
        $errors = [];

        $quoteId = $this->normalizeRequiredString($payload['quote_id'] ?? null, 'quote_id', 128, $errors);
        $clientId = $this->normalizeRequiredString($payload['client_id'] ?? null, 'client_id', 128, $errors);

        $currencyRaw = $payload['currency'] ?? null;
        $currency = '';
        if (!is_string($currencyRaw) || preg_match('/^[A-Za-z]{3}$/', trim($currencyRaw)) !== 1) {
            $errors['currency'] = 'Must be a valid 3-letter ISO 4217 currency code.';
        } else {
            $currency = strtoupper(trim($currencyRaw));
        }

        $lineItemsRaw = $payload['line_items'] ?? null;
        $normalizedLineItems = [];
        if (!is_array($lineItemsRaw) || $lineItemsRaw === [] || !array_is_list($lineItemsRaw)) {
            $errors['line_items'] = 'Must be a non-empty list of line item objects.';
        } else {
            foreach ($lineItemsRaw as $idx => $item) {
                if (!is_array($item)) {
                    $errors["line_items.{$idx}"] = 'Each line item must be an object.';
                    continue;
                }

                $descRaw = $item['description'] ?? null;
                if (!is_string($descRaw) || trim($descRaw) === '' || strlen(trim($descRaw)) > 500) {
                    $errors["line_items.{$idx}.description"] = 'Description must be a non-empty string up to 500 characters.';
                }

                $qtyRaw = $item['quantity'] ?? null;
                if (!$this->isValidDecimal($qtyRaw) || (float) $qtyRaw <= 0.0) {
                    $errors["line_items.{$idx}.quantity"] = 'Quantity must be a positive number.';
                }

                $priceRaw = $item['unit_price'] ?? null;
                if (!$this->isValidDecimal($priceRaw) || (float) $priceRaw < 0.0) {
                    $errors["line_items.{$idx}.unit_price"] = 'Unit price must be a non-negative number.';
                }

                $taxRateRaw = $item['tax_rate'] ?? '0.00';
                if (!$this->isValidDecimal($taxRateRaw) || (float) $taxRateRaw < 0.0 || (float) $taxRateRaw > 100.0) {
                    $errors["line_items.{$idx}.tax_rate"] = 'Tax rate must be between 0 and 100.';
                }

                if (
                    !isset($errors["line_items.{$idx}.description"])
                    && !isset($errors["line_items.{$idx}.quantity"])
                    && !isset($errors["line_items.{$idx}.unit_price"])
                    && !isset($errors["line_items.{$idx}.tax_rate"])
                ) {
                    $normalizedLineItems[] = [
                        'description' => trim((string) $descRaw),
                        'quantity' => $this->normalizeDecimalString($qtyRaw),
                        'unit_price' => $this->normalizeDecimalString($priceRaw),
                        'tax_rate' => $this->normalizeDecimalString($taxRateRaw),
                    ];
                }
            }
        }

        $envelopeId = $this->normalizeOptionalString($payload['r33_envelope_id'] ?? null, 'r33_envelope_id', 128, $errors);
        $signerEmail = $this->normalizeOptionalString($payload['r33_signer_email'] ?? null, 'r33_signer_email', 254, $errors);
        if ($signerEmail !== null && filter_var($signerEmail, FILTER_VALIDATE_EMAIL) === false) {
            $errors['r33_signer_email'] = 'Must be a valid email address.';
        }

        $allowedIdsRaw = $payload['allowed_doc_ids'] ?? ($payload['r22_allowed_ids'] ?? []);
        $allowedDocIds = $this->normalizeIntList($allowedIdsRaw, 'allowed_doc_ids', $errors);

        $queryText = $this->normalizeOptionalString($payload['query_text'] ?? null, 'query_text', 2000, $errors) ?? '';
        $filters = $this->normalizeFilters($payload['filters'] ?? [], $errors);
        $sources = $this->normalizeSources($payload['sources'] ?? self::DEFAULT_SOURCES, $errors);
        $limit = $this->normalizeLimit($payload['limit'] ?? self::DEFAULT_LIMIT, $errors);
        $cursor = $this->normalizeOptionalString($payload['cursor'] ?? null, 'cursor', 1024, $errors);
        $correlationId = $this->normalizeCorrelationId($payload['correlation_id'] ?? null, $errors);
        $memoryCeiling = $this->normalizeMemoryCeiling(
            $payload['memory_ceiling_bytes'] ?? CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES,
            $errors
        );

        if ($errors !== []) {
            throw DomainException::validation('Invalid execute payload.', ['errors' => $errors]);
        }

        return [
            'quote_id' => $quoteId,
            'client_id' => $clientId,
            'currency' => $currency,
            'line_items' => $normalizedLineItems,
            'r33_envelope_id' => $envelopeId,
            'r33_signer_email' => $signerEmail,
            'allowed_doc_ids' => $allowedDocIds,
            'query_text' => $queryText,
            'filters' => $filters,
            'sources' => $sources,
            'limit' => $limit,
            'cursor' => $cursor,
            'correlation_id' => $correlationId,
            'memory_ceiling_bytes' => $memoryCeiling,
        ];
    }

    /**
     * Validate and normalize a read-only federated query payload.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateQueryPayload(array $payload): array
    {
        /** @var array<string, string> $errors */
        $errors = [];

        $filters = $this->normalizeFilters($payload['filters'] ?? [], $errors);
        $sources = $this->normalizeSources($payload['sources'] ?? self::DEFAULT_SOURCES, $errors);
        $limit = $this->normalizeLimit($payload['limit'] ?? self::DEFAULT_LIMIT, $errors);
        $cursor = $this->normalizeOptionalString($payload['cursor'] ?? null, 'cursor', 1024, $errors);

        $allowedRaw = $payload['r22_allowed_ids'] ?? ($payload['allowed_doc_ids'] ?? []);
        $r22AllowedIds = $this->normalizeIntList($allowedRaw, 'r22_allowed_ids', $errors);

        $queryText = $this->normalizeOptionalString($payload['query_text'] ?? null, 'query_text', 2000, $errors) ?? '';
        $correlationId = $this->normalizeCorrelationId($payload['correlation_id'] ?? null, $errors);

        $rawMemory = $payload['memory_ceiling_bytes'] ?? CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES;
        if (is_int($rawMemory) && $rawMemory > CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES) {
            throw DomainException::memoryLimitExceeded(
                sprintf(
                    'Requested memory_ceiling_bytes (%d) exceeds hard ceiling (%d).',
                    $rawMemory,
                    CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES
                ),
                [
                    'requested_bytes' => $rawMemory,
                    'hard_ceiling_bytes' => CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES,
                ]
            );
        }
        $memoryCeiling = $this->normalizeMemoryCeiling($rawMemory, $errors);

        if ($errors !== []) {
            throw DomainException::validation('Invalid query payload.', ['errors' => $errors]);
        }

        return [
            'filters' => $filters,
            'sources' => $sources,
            'limit' => $limit,
            'cursor' => $cursor,
            'r22_allowed_ids' => $r22AllowedIds,
            'query_text' => $queryText,
            'memory_ceiling_bytes' => $memoryCeiling,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * Validate a state transition payload against the current state.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateTransitionPayload(array $payload, string $currentStatus): array
    {
        if (!in_array($currentStatus, self::ALLOWED_STATUSES, true)) {
            throw DomainException::conflict(
                sprintf('Current status "%s" is not recognized.', $currentStatus),
                ['current_status' => $currentStatus]
            );
        }

        /** @var array<string, string> $errors */
        $errors = [];

        $targetRaw = $payload['target_status'] ?? null;
        if (!is_string($targetRaw) || trim($targetRaw) === '') {
            $errors['target_status'] = 'target_status is required.';
        } else {
            $targetStatus = strtoupper(trim($targetRaw));
            if (!in_array($targetStatus, self::ALLOWED_STATUSES, true)) {
                $errors['target_status'] = sprintf('Unsupported target_status "%s".', $targetStatus);
            }
        }

        $signatureHash = $this->normalizeOptionalString($payload['r33_signature_hash'] ?? null, 'r33_signature_hash', 256, $errors);
        $invoiceNumber = $this->normalizeOptionalString($payload['invoice_number'] ?? null, 'invoice_number', 128, $errors);
        $reason = $this->normalizeOptionalString($payload['reason'] ?? null, 'reason', 500, $errors);
        $correlationId = $this->normalizeCorrelationId($payload['correlation_id'] ?? null, $errors);

        if ($errors !== []) {
            throw DomainException::validation('Invalid transition payload.', ['errors' => $errors]);
        }

        $targetStatus = strtoupper(trim((string) $targetRaw));
        $allowedTargets = array_key_exists($currentStatus, self::VALID_TRANSITIONS) ? self::VALID_TRANSITIONS[$currentStatus] : [];
        if (!in_array($targetStatus, $allowedTargets, true)) {
            throw DomainException::conflict(
                sprintf('Invalid status transition from %s to %s.', $currentStatus, $targetStatus),
                [
                    'current_status' => $currentStatus,
                    'target_status' => $targetStatus,
                    'allowed_transitions' => $allowedTargets,
                ]
            );
        }

        return [
            'target_status' => $targetStatus,
            'r33_signature_hash' => $signatureHash,
            'invoice_number' => $invoiceNumber,
            'reason' => $reason,
            'correlation_id' => $correlationId,
        ];
    }

    /**
     * Build a CloudEvents v1.0 envelope for Quote-to-R33-Signature-to-Invoice state changes.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $tenantId,
        string $stateId,
        string $status,
        array $data,
        string $auditChecksum,
    ): array {
        return [
            'specversion' => '1.0',
            'type' => self::EVENT_TYPE,
            'source' => self::EVENT_SOURCE,
            'id' => $this->generateUuidV4(),
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'datacontenttype' => 'application/json',
            'subject' => $stateId,
            'tenantid' => $tenantId,
            'auditchecksum' => $auditChecksum,
            'data' => array_merge(
                $data,
                [
                    'state_id' => $stateId,
                    'status' => $status,
                    'schema_version' => self::SCHEMA_VERSION,
                ]
            ),
        ];
    }

    /**
     * @param array<string, string> $errors
     */
    private function normalizeRequiredString(mixed $value, string $field, int $maxLen, array &$errors): string
    {
        if (!is_string($value) || trim($value) === '') {
            $errors[$field] = sprintf('%s must be a non-empty string.', $field);
            return '';
        }

        $trimmed = trim($value);
        if (strlen($trimmed) > $maxLen) {
            $errors[$field] = sprintf('%s must not exceed %d characters.', $field, $maxLen);
            return '';
        }

        return $trimmed;
    }

    /**
     * @param array<string, string> $errors
     */
    private function normalizeOptionalString(mixed $value, string $field, int $maxLen, array &$errors): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }

        if (!is_string($value)) {
            $errors[$field] = sprintf('%s must be a string.', $field);
            return null;
        }

        $trimmed = trim($value);
        if (strlen($trimmed) > $maxLen) {
            $errors[$field] = sprintf('%s must not exceed %d characters.', $field, $maxLen);
            return null;
        }

        return $trimmed === '' ? null : $trimmed;
    }

    /**
     * @param array<string, string> $errors
     */
    private function normalizeCorrelationId(mixed $value, array &$errors): string
    {
        if ($value === null || $value === '') {
            return '';
        }

        if (!is_string($value)) {
            $errors['correlation_id'] = 'correlation_id must be a string.';
            return '';
        }

        if (preg_match('/[\r\n]/', $value) === 1) {
            $errors['correlation_id'] = 'correlation_id must not contain CR or LF characters.';
            return '';
        }

        $trimmed = trim($value);
        if (strlen($trimmed) > 128) {
            $errors['correlation_id'] = 'correlation_id must not exceed 128 characters.';
            return '';
        }

        return $trimmed;
    }

    /**
     * @param array<string, string> $errors
     * @return list<int>
     */
    private function normalizeIntList(mixed $value, string $field, array &$errors): array
    {
        if ($value === null || $value === []) {
            return [];
        }

        if (!is_array($value)) {
            $errors[$field] = sprintf('%s must be a list of non-negative integers.', $field);
            return [];
        }

        $result = [];
        foreach ($value as $item) {
            if (!is_int($item) || $item < 0) {
                $errors[$field] = sprintf('%s must contain only non-negative integers.', $field);
                return [];
            }
            $result[] = $item;
        }

        return array_values(array_unique($result));
    }

    /**
     * @param array<string, string> $errors
     * @return array<string, mixed>
     */
    private function normalizeFilters(mixed $value, array &$errors): array
    {
        if ($value === null || $value === []) {
            return [];
        }

        if (!is_array($value)) {
            $errors['filters'] = 'filters must be an object/associative array.';
            return [];
        }

        /** @var array<string, mixed> $normalized */
        $normalized = [];
        foreach ($value as $key => $val) {
            $normalized[(string) $key] = $val;
        }

        return $normalized;
    }

    /**
     * @param array<string, string> $errors
     * @return list<string>
     */
    private function normalizeSources(mixed $value, array &$errors): array
    {
        if ($value === null || $value === []) {
            return self::DEFAULT_SOURCES;
        }

        if (!is_array($value) || !array_is_list($value)) {
            $errors['sources'] = 'sources must be a list of non-empty strings.';
            return self::DEFAULT_SOURCES;
        }

        $normalized = [];
        foreach ($value as $source) {
            if (!is_string($source) || trim($source) === '') {
                $errors['sources'] = 'Each source must be a non-empty string.';
                return self::DEFAULT_SOURCES;
            }
            $normalized[] = trim($source);
        }

        return array_values(array_unique($normalized));
    }

    /**
     * @param array<string, string> $errors
     */
    private function normalizeLimit(mixed $value, array &$errors): int
    {
        if (!is_int($value) || $value < 1 || $value > self::MAX_LIMIT) {
            $errors['limit'] = sprintf('limit must be an integer between 1 and %d.', self::MAX_LIMIT);
            return self::DEFAULT_LIMIT;
        }

        return $value;
    }

    /**
     * @param array<string, string> $errors
     */
    private function normalizeMemoryCeiling(mixed $value, array &$errors): int
    {
        if (!is_int($value) || $value < 1 || $value > CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES) {
            $errors['memory_ceiling_bytes'] = sprintf(
                'memory_ceiling_bytes must be an integer between 1 and %d.',
                CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES
            );
            return CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES;
        }

        return $value;
    }

    private function isValidDecimal(mixed $value): bool
    {
        if (is_int($value) || is_float($value)) {
            return is_finite((float) $value);
        }

        if (is_string($value)) {
            return preg_match('/^-?\d+(?:\.\d+)?$/', trim($value)) === 1;
        }

        return false;
    }

    private function normalizeDecimalString(mixed $value): string
    {
        if (is_string($value)) {
            return trim($value);
        }

        if (is_int($value)) {
            return (string) $value;
        }

        return number_format((float) $value, 6, '.', '');
    }

    private function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
