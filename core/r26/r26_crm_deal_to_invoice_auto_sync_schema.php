<?php

declare(strict_types=1);

namespace Core\R26;

class R26CrmDealToInvoiceAutoSyncSchema
{
    public const SCHEMA_VERSION = 'internal.core.v1';
    public const FEATURE_ID = 'R20-F04';
    public const CANONICAL_OWNER = 'R20';
    public const EVENT_TYPE = 'com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1';
    public const EVENT_SOURCE = '/invoise_rj/core/r26/r20-f04';

    /** @var list<string> */
    public const VALID_STATUSES = [
        'QUEUED',
        'VALIDATED',
        'EXTRACTED',
        'GROUNDED',
        'INVOICE_DRAFTED',
        'SYNCED',
        'DEGRADED_FALLBACK',
        'NEEDS_REVIEW',
        'APPROVED',
        'COMPLETED',
        'FAILED',
        'CANCELLED',
    ];

    /** @var list<string> */
    private const TOP_LEVEL_DEAL_FIELDS = [
        'deal_id',
        'account_name',
        'company_name',
        'client_name',
        'customer_name',
        'contact_email',
        'customer_email',
        'billing_email',
        'currency',
        'currency_code',
        'line_items',
        'discount_pct',
        'tax_rate_pct',
        'payment_terms_days',
        'po_number',
        'notes',
        'raw_text',
        'source_text',
        'crm_provider',
        'deal_stage',
        'amount',
        'deal_value',
        'total_amount',
        'deal_name',
    ];

    /**
     * @param array<string, mixed> $payload
     * @return array{valid: bool, errors: list<string>, normalized: array<string, mixed>}
     */
    public function validateExecutePayload(array $payload): array
    {
        $errors = [];

        $schemaVersion = self::SCHEMA_VERSION;
        if (array_key_exists('schema_version', $payload) && $payload['schema_version'] !== null) {
            if (!is_string($payload['schema_version']) || $payload['schema_version'] !== self::SCHEMA_VERSION) {
                $errors[] = 'schema_version must equal ' . self::SCHEMA_VERSION . '.';
            } else {
                $schemaVersion = $payload['schema_version'];
            }
        }

        $metadata = [];
        if (array_key_exists('metadata', $payload) && $payload['metadata'] !== null) {
            if (!is_array($payload['metadata'])) {
                $errors[] = 'metadata must be an object or null.';
            } else {
                $metadata = $payload['metadata'];
            }
        }

        $crmDeal = [];
        foreach (self::TOP_LEVEL_DEAL_FIELDS as $field) {
            if (array_key_exists($field, $payload) && $payload[$field] !== null) {
                $crmDeal[$field] = $payload[$field];
            }
        }

        if (array_key_exists('crm_deal', $payload) && $payload['crm_deal'] !== null) {
            if (!is_array($payload['crm_deal'])) {
                $errors[] = 'crm_deal must be an object.';
            } else {
                foreach ($payload['crm_deal'] as $key => $value) {
                    $crmDeal[(string) $key] = $value;
                }
            }
        }

        $dealId = '';
        if (isset($crmDeal['deal_id']) && is_string($crmDeal['deal_id'])) {
            $dealId = trim($crmDeal['deal_id']);
        } elseif (isset($payload['deal_id']) && is_string($payload['deal_id'])) {
            $dealId = trim($payload['deal_id']);
        }

        if ($dealId === '') {
            $errors[] = 'deal_id is required and must be a non-empty string.';
        } elseif (strlen($dealId) > 128) {
            $errors[] = 'deal_id must not exceed 128 characters.';
        } else {
            $crmDeal['deal_id'] = $dealId;
        }

        if (isset($crmDeal['currency'])) {
            if (!is_string($crmDeal['currency']) || preg_match('/^[A-Za-z]{3}\z/', trim($crmDeal['currency'])) !== 1) {
                $errors[] = 'currency must be a valid 3-letter ISO currency code.';
            } else {
                $crmDeal['currency'] = strtoupper(trim($crmDeal['currency']));
            }
        }

        foreach (['discount_pct', 'tax_rate_pct'] as $pctField) {
            if (array_key_exists($pctField, $crmDeal) && $crmDeal[$pctField] !== null && $crmDeal[$pctField] !== '') {
                if (!is_numeric($crmDeal[$pctField])) {
                    $errors[] = $pctField . ' must be numeric.';
                } else {
                    $numericPct = (float) $crmDeal[$pctField];
                    if ($numericPct < 0.0 || $numericPct > 100.0) {
                        $errors[] = $pctField . ' must be between 0 and 100.';
                    }
                }
            }
        }

        if (array_key_exists('payment_terms_days', $crmDeal) && $crmDeal['payment_terms_days'] !== null) {
            if (!is_int($crmDeal['payment_terms_days'])) {
                $errors[] = 'payment_terms_days must be an integer.';
            } elseif ($crmDeal['payment_terms_days'] < 0 || $crmDeal['payment_terms_days'] > 365) {
                $errors[] = 'payment_terms_days must be between 0 and 365.';
            }
        }

        if (array_key_exists('line_items', $crmDeal) && $crmDeal['line_items'] !== null) {
            if (!is_array($crmDeal['line_items']) || !array_is_list($crmDeal['line_items'])) {
                $errors[] = 'line_items must be a list of objects.';
            } else {
                foreach ($crmDeal['line_items'] as $idx => $item) {
                    if (!is_array($item)) {
                        $errors[] = 'line_items[' . (string) $idx . '] must be an object.';
                        continue;
                    }
                    if (isset($item['quantity']) && !is_numeric($item['quantity'])) {
                        $errors[] = 'line_items[' . (string) $idx . '].quantity must be numeric.';
                    }
                    if (isset($item['unit_price']) && !is_numeric($item['unit_price'])) {
                        $errors[] = 'line_items[' . (string) $idx . '].unit_price must be numeric.';
                    }
                }
            }
        }

        $forceFallback = false;
        if (array_key_exists('force_fallback', $payload) && $payload['force_fallback'] !== null) {
            if (!is_bool($payload['force_fallback'])) {
                $errors[] = 'force_fallback must be a boolean.';
            } else {
                $forceFallback = $payload['force_fallback'];
            }
        }

        $normalized = [
            'schema_version' => $schemaVersion,
            'deal_id' => $dealId,
            'crm_deal' => $crmDeal,
            'metadata' => $metadata,
            'force_fallback' => $forceFallback,
        ];

        if (isset($payload['webhook_url']) && is_string($payload['webhook_url']) && trim($payload['webhook_url']) !== '') {
            $normalized['webhook_url'] = trim($payload['webhook_url']);
        }

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => $normalized,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{valid: bool, errors: list<string>, normalized: array<string, mixed>}
     */
    public function validateTransitionPayload(array $payload): array
    {
        $errors = [];

        $rawTarget = $payload['target_status'] ?? ($payload['status'] ?? null);
        $targetStatus = is_string($rawTarget) ? strtoupper(trim($rawTarget)) : '';

        if ($targetStatus === '' || !in_array($targetStatus, self::VALID_STATUSES, true)) {
            $errors[] = 'target_status must be one of: ' . implode(', ', self::VALID_STATUSES) . '.';
        }

        $reason = '';
        if (array_key_exists('reason', $payload) && $payload['reason'] !== null) {
            if (!is_string($payload['reason'])) {
                $errors[] = 'reason must be a string.';
            } else {
                $reason = trim($payload['reason']);
            }
        }

        $actorNote = '';
        if (array_key_exists('actor_note', $payload) && $payload['actor_note'] !== null) {
            if (!is_string($payload['actor_note'])) {
                $errors[] = 'actor_note must be a string.';
            } else {
                $actorNote = trim($payload['actor_note']);
            }
        }

        $metadata = [];
        if (array_key_exists('metadata', $payload) && $payload['metadata'] !== null) {
            if (!is_array($payload['metadata'])) {
                $errors[] = 'metadata must be an object or null.';
            } else {
                $metadata = $payload['metadata'];
            }
        }

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => [
                'target_status' => $targetStatus,
                'reason' => $reason,
                'actor_note' => $actorNote,
                'metadata' => $metadata,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $data
     */
    public function canonicalJson(array $data): string
    {
        $canonical = $this->canonicalizeValue($data);

        return json_encode(
            $canonical,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }

    /**
     * @param array<string, mixed> $normalizedPayload
     */
    public function requestFingerprint(array $normalizedPayload): string
    {
        return hash('sha256', $this->canonicalJson($normalizedPayload));
    }

    /**
     * @param array<string, mixed> $dataPayload
     * @return array<string, mixed>
     */
    public function buildEventEnvelope(
        string $executionId,
        string $tenantId,
        string $correlationId,
        string $status,
        string $auditChecksum,
        int $sequence,
        array $dataPayload,
        bool $degradedFallback = false
    ): array {
        $enrichedData = array_merge($dataPayload, [
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'execution_id' => $executionId,
            'tenant_id' => $tenantId,
            'correlation_id' => $correlationId,
            'status' => $status,
            'audit_checksum' => $auditChecksum,
            'degraded_fallback_used' => $degradedFallback,
        ]);

        return [
            'specversion' => '1.0',
            'id' => sprintf('%s-seq-%d', $executionId, $sequence),
            'type' => self::EVENT_TYPE,
            'source' => self::EVENT_SOURCE,
            'subject' => $executionId,
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'datacontenttype' => 'application/json',
            'schemaversion' => self::SCHEMA_VERSION,
            'schema_version' => self::SCHEMA_VERSION,
            'feature_id' => self::FEATURE_ID,
            'canonical_owner' => self::CANONICAL_OWNER,
            'tenant_id' => $tenantId,
            'correlation_id' => $correlationId,
            'sequence' => $sequence,
            'data' => $enrichedData,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function loadJsonSchema(): array
    {
        $schemaPath = __DIR__ . '/r26_crm_deal_to_invoice_auto_sync_schema.json';
        $rawContent = file_get_contents($schemaPath);
        if (!is_string($rawContent) || $rawContent === '') {
            throw new DomainException(
                'Unable to read R26 JSON schema contract.',
                'SCHEMA_FILE_UNREADABLE',
                500
            );
        }

        try {
            $decoded = json_decode($rawContent, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new DomainException(
                'Invalid R26 JSON schema contract.',
                'SCHEMA_FILE_INVALID',
                500,
                [],
                false,
                $e
            );
        }

        if (!is_array($decoded)) {
            throw new DomainException(
                'R26 JSON schema root must be a JSON object.',
                'SCHEMA_FILE_INVALID',
                500
            );
        }

        return $decoded;
    }

    private function canonicalizeValue(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (array_is_list($value)) {
            $list = [];
            foreach ($value as $item) {
                $list[] = $this->canonicalizeValue($item);
            }

            return $list;
        }

        $map = [];
        foreach ($value as $key => $item) {
            $map[(string) $key] = $this->canonicalizeValue($item);
        }
        ksort($map, SORT_STRING);

        return $map;
    }
}
