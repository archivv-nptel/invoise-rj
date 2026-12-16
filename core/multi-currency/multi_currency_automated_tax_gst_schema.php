<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Contract validator, canonicalizer, and CloudEvent envelope builder for Feature R20-F02.
 */
final class MultiCurrencyAutomatedTaxGstSchema
{
    public const SCHEMA_VERSION = 'internal.core.v1';

    public const FEATURE_ID = 'R20-F02';

    public const CANONICAL_OWNER = 'R20';

    public const EVENT_TYPE = 'com.meridian.r20.multi_currency_automated_tax_gst.v1';

    public const EVENT_SOURCE = '/invoise_rj/core/multi-currency/r20-f02';

    /** @var list<string> */
    public const SUPPORTED_CURRENCIES = [
        'USD',
        'EUR',
        'GBP',
        'INR',
        'AUD',
        'CAD',
        'SGD',
        'JPY',
        'CHF',
        'SEK',
        'NOK',
        'DKK',
        'NZD',
        'AED',
        'BRL',
        'MXN',
    ];

    /** @var list<string> */
    public const SUPPORTED_REGIMES = [
        'EU_VAT',
        'IN_GST',
        'UK_VAT',
        'AU_GST',
        'SG_GST',
        'CA_GST_HST',
        'US_SALES',
        'EXEMPT',
    ];

    /** @var list<string> */
    public const SUPPORTED_TAX_CATEGORIES = ['S', 'Z', 'E', 'AE', 'K', 'G', 'O'];

    /** @var list<string> */
    public const VALID_STATUSES = [
        'QUEUED',
        'VALIDATED',
        'TRANSFORMING',
        'CHECKPOINTED',
        'DEGRADED_FALLBACK',
        'COMPLETED',
        'SETTLED',
        'ARCHIVED',
        'FAILED',
        'CANCELLED',
    ];

    private const MAX_LINE_ITEMS = 5000;

    private const MAX_METADATA_KEYS = 32;

    /**
     * Validates and normalizes an execute request payload.
     *
     * @param array<string, mixed> $payload
     * @return array{valid: bool, errors: list<string>, normalized: array<string, mixed>}
     */
    public function validateExecutePayload(array $payload): array
    {
        $errors = [];

        if (array_key_exists('schema_version', $payload) && $payload['schema_version'] !== null) {
            if (!is_string($payload['schema_version']) || trim($payload['schema_version']) !== self::SCHEMA_VERSION) {
                $errors[] = sprintf(
                    'Unsupported schema_version: %s. Expected %s.',
                    is_scalar($payload['schema_version']) ? (string) $payload['schema_version'] : 'invalid',
                    self::SCHEMA_VERSION
                );
            }
        }

        $targetCurrency = '';
        if (!isset($payload['target_currency']) || !is_string($payload['target_currency'])) {
            $errors[] = 'target_currency is required and must be a 3-letter ISO-4217 code.';
        } else {
            $targetCurrency = strtoupper(trim($payload['target_currency']));
            if (!in_array($targetCurrency, self::SUPPORTED_CURRENCIES, true)) {
                $errors[] = sprintf('Unsupported target_currency: %s.', $targetCurrency);
            }
        }

        if (!array_key_exists('source_currency', $payload) && array_key_exists('base_currency', $payload)) {
            $payload['source_currency'] = $payload['base_currency'];
        }
        if (!array_key_exists('country_code', $payload) && array_key_exists('jurisdiction', $payload)) {
            $payload['country_code'] = $payload['jurisdiction'];
        }

        $sourceCurrency = $targetCurrency !== '' ? $targetCurrency : 'USD';
        if (array_key_exists('source_currency', $payload) && $payload['source_currency'] !== null) {
            if (!is_string($payload['source_currency'])) {
                $errors[] = 'source_currency must be a 3-letter ISO-4217 code.';
            } else {
                $sourceCurrency = strtoupper(trim($payload['source_currency']));
                if (!in_array($sourceCurrency, self::SUPPORTED_CURRENCIES, true)) {
                    $errors[] = sprintf('Unsupported source_currency: %s.', $sourceCurrency);
                }
            }
        }

        $taxRegime = 'EXEMPT';
        if (array_key_exists('tax_regime', $payload) && $payload['tax_regime'] !== null) {
            if (!is_string($payload['tax_regime'])) {
                $errors[] = 'tax_regime must be a string.';
            } else {
                $taxRegime = strtoupper(trim($payload['tax_regime']));
                if (!in_array($taxRegime, self::SUPPORTED_REGIMES, true)) {
                    $errors[] = sprintf('Unsupported tax_regime: %s.', $taxRegime);
                }
            }
        }

        $countryCode = null;
        if (array_key_exists('country_code', $payload) && $payload['country_code'] !== null) {
            if (!is_string($payload['country_code'])) {
                $errors[] = 'country_code must be a 2-letter ISO-3166-1 alpha-2 string.';
            } else {
                $candidateCountry = strtoupper(trim($payload['country_code']));
                if ($candidateCountry !== '' && preg_match('/^[A-Z]{2}$/', $candidateCountry) !== 1) {
                    $errors[] = 'country_code must match ^[A-Z]{2}$.';
                } else {
                    $countryCode = $candidateCountry === '' ? null : $candidateCountry;
                }
            }
        }

        $stateCode = null;
        if (array_key_exists('state_code', $payload) && $payload['state_code'] !== null) {
            if (!is_string($payload['state_code'])) {
                $errors[] = 'state_code must be a string.';
            } else {
                $candidateState = strtoupper(trim($payload['state_code']));
                if (strlen($candidateState) > 16) {
                    $errors[] = 'state_code must not exceed 16 characters.';
                } else {
                    $stateCode = $candidateState === '' ? null : $candidateState;
                }
            }
        }

        $reverseCharge = false;
        if (array_key_exists('reverse_charge', $payload) && $payload['reverse_charge'] !== null) {
            if (!is_bool($payload['reverse_charge'])) {
                $errors[] = 'reverse_charge must be a boolean.';
            } else {
                $reverseCharge = $payload['reverse_charge'];
            }
        }

        $interState = false;
        if (array_key_exists('inter_state', $payload) && $payload['inter_state'] !== null) {
            if (!is_bool($payload['inter_state'])) {
                $errors[] = 'inter_state must be a boolean.';
            } else {
                $interState = $payload['inter_state'];
            }
        }

        $fxRateOverride = null;
        if (array_key_exists('fx_rate_override', $payload) && $payload['fx_rate_override'] !== null) {
            $rawOverride = $payload['fx_rate_override'];
            if (!is_string($rawOverride) && !is_int($rawOverride) && !is_float($rawOverride)) {
                $errors[] = 'fx_rate_override must be a positive decimal value.';
            } else {
                try {
                    $normalizedOverride = BcMathDecimal::normalize($rawOverride, BcMathDecimal::SCALE);
                    if (BcMathDecimal::compare($normalizedOverride, '0', BcMathDecimal::SCALE) <= 0) {
                        $errors[] = 'fx_rate_override must be greater than zero.';
                    } else {
                        $fxRateOverride = $normalizedOverride;
                    }
                } catch (DomainException) {
                    $errors[] = 'fx_rate_override is not a valid decimal.';
                }
            }
        }

        $peppolSchemeId = null;
        if (array_key_exists('peppol_scheme_id', $payload) && $payload['peppol_scheme_id'] !== null) {
            if (!is_string($payload['peppol_scheme_id'])) {
                $errors[] = 'peppol_scheme_id must be a string.';
            } else {
                $candidateScheme = trim($payload['peppol_scheme_id']);
                if ($candidateScheme !== '') {
                    if (!FxAndTaxEngine::isValidPeppolSchemeId($candidateScheme)) {
                        $errors[] = sprintf('Invalid peppol_scheme_id: %s.', $candidateScheme);
                    } else {
                        $peppolSchemeId = $candidateScheme;
                    }
                }
            }
        }

        $batchWindowSize = ZeroCopyBatchPipeline::DEFAULT_WINDOW_SIZE;
        if (array_key_exists('batch_window_size', $payload) && $payload['batch_window_size'] !== null) {
            if (!is_int($payload['batch_window_size'])) {
                $errors[] = 'batch_window_size must be an integer.';
            } elseif (
                $payload['batch_window_size'] < ZeroCopyBatchPipeline::MIN_WINDOW_SIZE
                || $payload['batch_window_size'] > ZeroCopyBatchPipeline::MAX_WINDOW_SIZE
            ) {
                $errors[] = sprintf(
                    'batch_window_size must be between %d and %d.',
                    ZeroCopyBatchPipeline::MIN_WINDOW_SIZE,
                    ZeroCopyBatchPipeline::MAX_WINDOW_SIZE
                );
            } else {
                $batchWindowSize = $payload['batch_window_size'];
            }
        }

        $metadata = $this->validateMetadata($payload['metadata'] ?? null, $errors);

        $normalizedLines = [];
        if (!isset($payload['line_items']) || !is_array($payload['line_items'])) {
            $errors[] = 'line_items is required and must be a non-empty list.';
        } else {
            $lineCount = count($payload['line_items']);
            if ($lineCount < 1 || $lineCount > self::MAX_LINE_ITEMS) {
                $errors[] = sprintf(
                    'line_items must contain between 1 and %d items.',
                    self::MAX_LINE_ITEMS
                );
            } else {
                foreach (array_values($payload['line_items']) as $index => $item) {
                    if (!is_array($item)) {
                        $errors[] = sprintf('line_items[%d] must be an object.', $index);
                        continue;
                    }
                    /** @var array<string, mixed> $typedItem */
                    $typedItem = $item;
                    $normalizedLines[] = $this->validateLineItem(
                        $typedItem,
                        $index,
                        $sourceCurrency,
                        $reverseCharge,
                        $interState,
                        $errors
                    );
                }
            }
        }

        $normalized = [
            'schema_version' => self::SCHEMA_VERSION,
            'source_currency' => $sourceCurrency,
            'target_currency' => $targetCurrency,
            'tax_regime' => $taxRegime,
            'country_code' => $countryCode,
            'state_code' => $stateCode,
            'reverse_charge' => $reverseCharge,
            'inter_state' => $interState,
            'fx_rate_override' => $fxRateOverride,
            'peppol_scheme_id' => $peppolSchemeId,
            'batch_window_size' => $batchWindowSize,
            'line_items' => $normalizedLines,
            'metadata' => $metadata,
        ];

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => $normalized,
        ];
    }

    /**
     * Validates and normalizes a state transition payload.
     *
     * @param array<string, mixed> $payload
     * @return array{valid: bool, errors: list<string>, normalized: array<string, mixed>}
     */
    public function validateTransitionPayload(array $payload): array
    {
        $errors = [];

        if (isset($payload['schema_version']) && $payload['schema_version'] !== self::SCHEMA_VERSION) {
            $errors[] = sprintf('Unsupported schema_version: %s.', is_scalar($payload['schema_version']) ? (string) $payload['schema_version'] : 'invalid');
        }

        $rawTarget = $payload['target_status'] ?? $payload['target_state'] ?? null;
        $targetStatus = '';
        if (!is_string($rawTarget) || trim($rawTarget) === '') {
            $errors[] = 'target_status is required and must be a string.';
        } else {
            $targetStatus = strtoupper(trim($rawTarget));
            if (!in_array($targetStatus, self::VALID_STATUSES, true)) {
                $errors[] = sprintf('Invalid target_status: %s.', $targetStatus);
            }
        }

        $reason = null;
        $rawReason = array_key_exists('reason', $payload) ? $payload['reason'] : ($payload['checkpoint_note'] ?? null);
        if ($rawReason !== null) {
            if (!is_string($rawReason)) {
                $errors[] = 'reason must be a string or null.';
            } elseif (strlen($rawReason) > 500) {
                $errors[] = 'reason must not exceed 500 characters.';
            } else {
                $trimmedReason = trim($rawReason);
                $reason = $trimmedReason === '' ? null : $trimmedReason;
            }
        }

        $metadata = $this->validateMetadata($payload['metadata'] ?? null, $errors);

        return [
            'valid' => $errors === [],
            'errors' => $errors,
            'normalized' => [
                'target_status' => $targetStatus,
                'reason' => $reason,
                'metadata' => $metadata,
            ],
        ];
    }

    /**
     * Produces deterministic canonical JSON with recursively sorted object keys.
     *
     * @param array<mixed> $data
     */
    public function canonicalJson(array $data): string
    {
        $sorted = self::sortRecursive($data);

        return json_encode($sorted, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * Computes a deterministic SHA-256 fingerprint for a normalized request payload.
     *
     * @param array<string, mixed> $normalizedPayload
     */
    public function requestFingerprint(array $normalizedPayload): string
    {
        return hash('sha256', self::SCHEMA_VERSION . '|' . $this->canonicalJson($normalizedPayload));
    }

    /**
     * Builds a CloudEvents 1.0 compliant envelope for R20-F02.
     *
     * @param array<string, mixed> $dataPayload
     * @return array{
     *     specversion: string,
     *     id: string,
     *     source: string,
     *     type: string,
     *     subject: string,
     *     time: string,
     *     datacontenttype: string,
     *     tenantid: string,
     *     correlationid: string,
     *     schemaversion: string,
     *     sequence: int,
     *     auditchecksum: string,
     *     degradedfallback: bool,
     *     data: array<string, mixed>
     * }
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
        $eventId = hash('sha256', implode('|', [
            $executionId,
            $tenantId,
            $status,
            (string) $sequence,
            $auditChecksum,
        ]));

        return [
            'specversion' => '1.0',
            'id' => substr($eventId, 0, 32),
            'source' => self::EVENT_SOURCE,
            'type' => self::EVENT_TYPE,
            'subject' => $executionId,
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'datacontenttype' => 'application/json',
            'tenantid' => $tenantId,
            'correlationid' => $correlationId,
            'schemaversion' => self::SCHEMA_VERSION,
            'sequence' => $sequence,
            'auditchecksum' => $auditChecksum,
            'degradedfallback' => $degradedFallback,
            'data' => array_merge(
                [
                    'feature_id' => self::FEATURE_ID,
                    'canonical_owner' => self::CANONICAL_OWNER,
                    'execution_id' => $executionId,
                    'tenant_id' => $tenantId,
                    'status' => $status,
                    'audit_checksum' => $auditChecksum,
                    'correlation_id' => $correlationId,
                    'degraded_fallback_used' => $degradedFallback,
                ],
                $dataPayload
            ),
        ];
    }

    /**
     * Loads the companion JSON Schema 2020-12 file from disk.
     *
     * @return array<string, mixed>
     */
    public function loadJsonSchema(): array
    {
        $path = __DIR__ . '/multi_currency_automated_tax_gst_schema.json';
        if (!is_file($path)) {
            throw new DomainException(
                'JSON schema file could not be located.',
                'SCHEMA_FILE_MISSING',
                500
            );
        }

        $raw = file_get_contents($path);
        if ($raw === false) {
            throw new DomainException(
                'JSON schema file could not be read.',
                'SCHEMA_FILE_UNREADABLE',
                500
            );
        }

        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new DomainException(
                'JSON schema content must decode to an object.',
                'SCHEMA_INVALID_JSON',
                500
            );
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * @param mixed $rawMetadata
     * @param list<string> $errors
     * @return array<string, mixed>
     */
    private function validateMetadata(mixed $rawMetadata, array &$errors): array
    {
        if ($rawMetadata === null) {
            return [];
        }

        if (!is_array($rawMetadata)) {
            $errors[] = 'metadata must be an object or null.';
            return [];
        }

        if (count($rawMetadata) > self::MAX_METADATA_KEYS) {
            $errors[] = sprintf('metadata must not exceed %d keys.', self::MAX_METADATA_KEYS);
            return [];
        }

        $normalized = [];
        foreach ($rawMetadata as $key => $value) {
            $stringKey = (string) $key;
            if (!is_scalar($value) && $value !== null) {
                $errors[] = sprintf('metadata.%s must be a scalar or null value.', $stringKey);
                continue;
            }
            $normalized[$stringKey] = $value;
        }

        return $normalized;
    }

    /**
     * @param array<string, mixed> $item
     * @param list<string> $errors
     * @return array<string, mixed>
     */
    private function validateLineItem(
        array $item,
        int $index,
        string $defaultSourceCurrency,
        bool $defaultReverseCharge,
        bool $defaultInterState,
        array &$errors
    ): array {
        $lineId = isset($item['line_id']) && is_string($item['line_id']) && trim($item['line_id']) !== ''
            ? trim($item['line_id'])
            : 'line-' . ($index + 1);

        $lineCurrency = $defaultSourceCurrency;
        $rawCurrency = $item['source_currency'] ?? ($item['currency'] ?? null);
        if ($rawCurrency !== null) {
            if (!is_string($rawCurrency)) {
                $errors[] = sprintf('line_items[%d].source_currency must be a string.', $index);
            } else {
                $lineCurrency = strtoupper(trim($rawCurrency));
                if (!in_array($lineCurrency, self::SUPPORTED_CURRENCIES, true)) {
                    $errors[] = sprintf(
                        'line_items[%d] has unsupported currency: %s.',
                        $index,
                        $lineCurrency
                    );
                }
            }
        }

        if (!array_key_exists('unit_price', $item) && array_key_exists('unit_amount', $item)) {
            $item['unit_price'] = $item['unit_amount'];
        }
        $hasUnitPrice = array_key_exists('unit_price', $item) && $item['unit_price'] !== null;
        $hasAmount = array_key_exists('amount', $item) && $item['amount'] !== null;

        if (!$hasUnitPrice && !$hasAmount) {
            $errors[] = sprintf('line_items[%d] must include unit_price or amount.', $index);
        }

        $quantity = '1.00000000';
        if (array_key_exists('quantity', $item) && $item['quantity'] !== null) {
            $rawQty = $item['quantity'];
            if (!is_string($rawQty) && !is_int($rawQty) && !is_float($rawQty)) {
                $errors[] = sprintf('line_items[%d].quantity must be a decimal.', $index);
            } else {
                try {
                    $quantity = BcMathDecimal::normalize($rawQty, BcMathDecimal::SCALE);
                    if (BcMathDecimal::compare($quantity, '0', BcMathDecimal::SCALE) <= 0) {
                        $errors[] = sprintf('line_items[%d].quantity must be greater than zero.', $index);
                    }
                } catch (DomainException) {
                    $errors[] = sprintf('line_items[%d].quantity is not a valid decimal.', $index);
                }
            }
        }

        $unitPrice = null;
        if ($hasUnitPrice) {
            $rawUnitPrice = $item['unit_price'];
            if (!is_string($rawUnitPrice) && !is_int($rawUnitPrice) && !is_float($rawUnitPrice)) {
                $errors[] = sprintf('line_items[%d].unit_price must be a decimal.', $index);
            } else {
                try {
                    $unitPrice = BcMathDecimal::normalize($rawUnitPrice, BcMathDecimal::SCALE);
                    if (BcMathDecimal::compare($unitPrice, '0', BcMathDecimal::SCALE) < 0) {
                        $errors[] = sprintf('line_items[%d].unit_price must not be negative.', $index);
                    }
                } catch (DomainException) {
                    $errors[] = sprintf('line_items[%d].unit_price is not a valid decimal.', $index);
                }
            }
        }

        $amount = null;
        if ($hasAmount) {
            $rawAmount = $item['amount'];
            if (!is_string($rawAmount) && !is_int($rawAmount) && !is_float($rawAmount)) {
                $errors[] = sprintf('line_items[%d].amount must be a decimal.', $index);
            } else {
                try {
                    $amount = BcMathDecimal::normalize($rawAmount, BcMathDecimal::SCALE);
                    if (BcMathDecimal::compare($amount, '0', BcMathDecimal::SCALE) < 0) {
                        $errors[] = sprintf('line_items[%d].amount must not be negative.', $index);
                    }
                } catch (DomainException) {
                    $errors[] = sprintf('line_items[%d].amount is not a valid decimal.', $index);
                }
            }
        }

        $discountAmount = null;
        if (array_key_exists('discount_amount', $item) && $item['discount_amount'] !== null) {
            $rawDiscount = $item['discount_amount'];
            if (!is_string($rawDiscount) && !is_int($rawDiscount) && !is_float($rawDiscount)) {
                $errors[] = sprintf('line_items[%d].discount_amount must be a decimal.', $index);
            } else {
                try {
                    $discountAmount = BcMathDecimal::normalize($rawDiscount, BcMathDecimal::SCALE);
                    if (BcMathDecimal::compare($discountAmount, '0', BcMathDecimal::SCALE) < 0) {
                        $errors[] = sprintf('line_items[%d].discount_amount must not be negative.', $index);
                    }
                } catch (DomainException) {
                    $errors[] = sprintf('line_items[%d].discount_amount is not a valid decimal.', $index);
                }
            }
        }

        $taxCategory = 'S';
        $rawCategory = $item['tax_category'] ?? ($item['peppol_tax_category'] ?? null);
        if ($rawCategory !== null) {
            if (!is_string($rawCategory)) {
                $errors[] = sprintf('line_items[%d].tax_category must be a string.', $index);
            } else {
                $taxCategory = strtoupper(trim($rawCategory));
                if (!in_array($taxCategory, self::SUPPORTED_TAX_CATEGORIES, true)) {
                    $errors[] = sprintf(
                        'line_items[%d] has unsupported tax_category: %s.',
                        $index,
                        $taxCategory
                    );
                }
            }
        }

        $lineSchemeId = null;
        if (array_key_exists('peppol_scheme_id', $item) && $item['peppol_scheme_id'] !== null) {
            if (!is_string($item['peppol_scheme_id'])) {
                $errors[] = sprintf('line_items[%d].peppol_scheme_id must be a string.', $index);
            } else {
                $candidateScheme = trim($item['peppol_scheme_id']);
                if ($candidateScheme !== '') {
                    if (!FxAndTaxEngine::isValidPeppolSchemeId($candidateScheme)) {
                        $errors[] = sprintf(
                            'line_items[%d] has invalid peppol_scheme_id: %s.',
                            $index,
                            $candidateScheme
                        );
                    } else {
                        $lineSchemeId = $candidateScheme;
                    }
                }
            }
        }

        $lineReverseCharge = array_key_exists('reverse_charge', $item) && is_bool($item['reverse_charge'])
            ? $item['reverse_charge']
            : $defaultReverseCharge;

        $lineInterState = array_key_exists('inter_state', $item) && is_bool($item['inter_state'])
            ? $item['inter_state']
            : $defaultInterState;

        $normalizedLine = [
            'line_id' => $lineId,
            'source_currency' => $lineCurrency,
            'quantity' => $quantity,
            'tax_category' => $taxCategory,
            'reverse_charge' => $lineReverseCharge,
            'inter_state' => $lineInterState,
        ];

        if ($unitPrice !== null) {
            $normalizedLine['unit_price'] = $unitPrice;
        }
        if ($amount !== null) {
            $normalizedLine['amount'] = $amount;
        }
        if ($discountAmount !== null) {
            $normalizedLine['discount_amount'] = $discountAmount;
        }
        if ($lineSchemeId !== null) {
            $normalizedLine['peppol_scheme_id'] = $lineSchemeId;
        }
        if (isset($item['description']) && is_string($item['description'])) {
            $normalizedLine['description'] = trim($item['description']);
        }

        return $normalizedLine;
    }

    /**
     * @param mixed $value
     * @return mixed
     */
    private static function sortRecursive(mixed $value): mixed
    {
        if (!is_array($value)) {
            return $value;
        }

        if (!array_is_list($value)) {
            ksort($value);
        }

        foreach ($value as $key => $item) {
            $value[$key] = self::sortRecursive($item);
        }

        return $value;
    }
}
