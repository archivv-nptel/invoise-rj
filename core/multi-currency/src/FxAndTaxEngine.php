<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

use InvoiceNinja\EInvoice\Standards\Peppol\SchemeId;

/**
 * Deterministic multi-currency FX conversion and automated Tax/GST/VAT calculation engine.
 */
final class FxAndTaxEngine
{
    /** @var array<string, numeric-string> */
    public const USD_BASE_RATES = [
        'USD' => '1.00000000',
        'EUR' => '0.92000000',
        'GBP' => '0.79000000',
        'INR' => '83.50000000',
        'AUD' => '1.53000000',
        'CAD' => '1.36000000',
        'SGD' => '1.34000000',
        'JPY' => '154.00000000',
        'CHF' => '0.88000000',
        'SEK' => '10.55000000',
        'NOK' => '10.85000000',
        'DKK' => '6.86000000',
        'NZD' => '1.67000000',
        'AED' => '3.67250000',
        'BRL' => '5.12000000',
        'MXN' => '17.15000000',
    ];

    /** @var array<string, numeric-string> */
    private const EU_VAT_RATES = [
        'DE' => '0.1900',
        'FR' => '0.2000',
        'NL' => '0.2100',
        'ES' => '0.2100',
        'IT' => '0.2200',
        'IE' => '0.2300',
        'SE' => '0.2500',
        'BE' => '0.2100',
        'AT' => '0.2000',
    ];

    /** @var array<string, numeric-string> */
    private const US_SALES_TAX_RATES = [
        'CA' => '0.0725',
        'NY' => '0.0800',
        'TX' => '0.0625',
        'WA' => '0.0650',
        'OR' => '0.0000',
        'DE' => '0.0000',
        'MT' => '0.0000',
        'NH' => '0.0000',
    ];

    /** @var list<string> */
    private const ZERO_RATE_PEPPOL_CATEGORIES = ['Z', 'E', 'AE', 'K', 'G', 'O'];

    /** @var list<string> */
    private const VALID_PEPPOL_CATEGORIES = ['S', 'Z', 'E', 'AE', 'K', 'G', 'O'];

    /**
     * Resolves an exact BCMath cross-rate from sourceCurrency to targetCurrency.
     */
    public function resolveFxRate(
        string $sourceCurrency,
        string $targetCurrency,
        ?string $fxRateOverride = null
    ): string {
        $source = strtoupper(trim($sourceCurrency));
        $target = strtoupper(trim($targetCurrency));

        if (!isset(self::USD_BASE_RATES[$source])) {
            throw new DomainException(
                sprintf('Unsupported source currency: %s', $source),
                'UNSUPPORTED_CURRENCY',
                422,
                ['currency' => $source]
            );
        }

        if (!isset(self::USD_BASE_RATES[$target])) {
            throw new DomainException(
                sprintf('Unsupported target currency: %s', $target),
                'UNSUPPORTED_CURRENCY',
                422,
                ['currency' => $target]
            );
        }

        if ($fxRateOverride !== null && trim($fxRateOverride) !== '') {
            $override = BcMathDecimal::normalize($fxRateOverride, BcMathDecimal::SCALE);
            if (BcMathDecimal::compare($override, '0', BcMathDecimal::SCALE) <= 0) {
                throw new DomainException(
                    'FX rate override must be greater than zero.',
                    'INVALID_FX_RATE_OVERRIDE',
                    422,
                    ['fx_rate_override' => $fxRateOverride]
                );
            }
            return $override;
        }

        if ($source === $target) {
            return '1.00000000';
        }

        return BcMathDecimal::div(
            self::USD_BASE_RATES[$target],
            self::USD_BASE_RATES[$source],
            BcMathDecimal::SCALE
        );
    }

    /**
     * Validates an optional Peppol/EN-16931 scheme identifier using R20-E002 SchemeId when available.
     */
    public static function isValidPeppolSchemeId(string $schemeId): bool
    {
        $trimmed = trim($schemeId);
        if ($trimmed === '') {
            return false;
        }

        if (class_exists(SchemeId::class)) {
            $registry = new SchemeId();
            return array_key_exists($trimmed, $registry->schemes)
                || array_key_exists($trimmed, $registry->schemeIDs);
        }

        return preg_match('/^\d{4}$/', $trimmed) === 1;
    }

    public function validatePeppolSchemeId(?string $schemeId): void
    {
        if ($schemeId === null || trim($schemeId) === '') {
            return;
        }

        if (!self::isValidPeppolSchemeId($schemeId)) {
            throw new DomainException(
                sprintf('Invalid Peppol scheme identifier: %s', $schemeId),
                'INVALID_PEPPOL_SCHEME_ID',
                422,
                ['peppol_scheme_id' => $schemeId]
            );
        }
    }

    /**
     * Calculates exact FX conversion and automated Tax/GST/VAT for a single line item.
     *
     * @param array<string, mixed> $lineItem
     * @param array<string, mixed> $context
     * @return array{
     *     line_id: string,
     *     source_currency: string,
     *     target_currency: string,
     *     net_source: string,
     *     fx_rate: string,
     *     net_target: string,
     *     tax_rate: string,
     *     tax_target: string,
     *     gross_target: string,
     *     tax_breakdown: list<array{code: string, rate: string, amount: string}>,
     *     peppol_tax_category: string,
     *     reverse_charge_applied: bool,
     *     cache_hit: bool
     * }
     */
    public function calculateLine(
        array $lineItem,
        array $context,
        ?DeterministicMemoCache $cache = null
    ): array {
        $validatePeppol = (bool) ($context['validate_peppol_scheme'] ?? true);
        if ($validatePeppol) {
            $lineScheme = is_string($lineItem['peppol_scheme_id'] ?? null)
                ? $lineItem['peppol_scheme_id']
                : null;
            $contextScheme = is_string($context['peppol_scheme_id'] ?? null)
                ? $context['peppol_scheme_id']
                : null;
            $this->validatePeppolSchemeId($lineScheme ?? $contextScheme);
        }

        $lineId = is_string($lineItem['line_id'] ?? null) && trim($lineItem['line_id']) !== ''
            ? trim($lineItem['line_id'])
            : 'line-0';

        $sourceCurrency = strtoupper(trim((string) (
            $lineItem['source_currency']
            ?? $lineItem['currency']
            ?? $context['source_currency']
            ?? 'USD'
        )));
        $targetCurrency = strtoupper(trim((string) (
            $context['target_currency']
            ?? $sourceCurrency
        )));

        $sourceMinorUnits = BcMathDecimal::minorUnitsForCurrency($sourceCurrency);
        $targetMinorUnits = BcMathDecimal::minorUnitsForCurrency($targetCurrency);

        $netSource = $this->resolveNetSource($lineItem, $sourceMinorUnits);

        $fxRateOverrideRaw = $lineItem['fx_rate_override'] ?? $context['fx_rate_override'] ?? null;
        $fxRateOverride = is_string($fxRateOverrideRaw) || is_int($fxRateOverrideRaw) || is_float($fxRateOverrideRaw)
            ? BcMathDecimal::normalize($fxRateOverrideRaw, BcMathDecimal::SCALE)
            : null;

        $taxRegime = strtoupper(trim((string) (
            $lineItem['tax_regime']
            ?? $context['tax_regime']
            ?? 'EXEMPT'
        )));

        $countryCode = strtoupper(trim((string) (
            $lineItem['country_code']
            ?? $context['country_code']
            ?? ''
        )));

        $stateCode = strtoupper(trim((string) (
            $lineItem['state_code']
            ?? $context['state_code']
            ?? ''
        )));

        $metadata = is_array($context['metadata'] ?? null) ? $context['metadata'] : [];
        $interState = (bool) (
            $lineItem['inter_state']
            ?? $context['inter_state']
            ?? $metadata['inter_state']
            ?? false
        );

        $rawCategory = strtoupper(trim((string) (
            $lineItem['tax_category']
            ?? $lineItem['peppol_tax_category']
            ?? $context['tax_category']
            ?? 'S'
        )));
        if (!in_array($rawCategory, self::VALID_PEPPOL_CATEGORIES, true)) {
            throw new DomainException(
                sprintf('Unsupported Peppol tax category: %s', $rawCategory),
                'UNSUPPORTED_TAX_CATEGORY',
                422,
                ['tax_category' => $rawCategory]
            );
        }

        $reverseChargeFlag = (bool) (
            $lineItem['reverse_charge']
            ?? $context['reverse_charge']
            ?? $metadata['reverse_charge']
            ?? false
        );

        $reverseChargeApplied = $reverseChargeFlag || $rawCategory === 'AE';
        $peppolTaxCategory = $reverseChargeApplied && $rawCategory === 'S' ? 'AE' : $rawCategory;

        $cacheKey = json_encode([
            'net_source' => $netSource,
            'source_currency' => $sourceCurrency,
            'target_currency' => $targetCurrency,
            'fx_rate_override' => $fxRateOverride,
            'tax_regime' => $taxRegime,
            'country_code' => $countryCode,
            'state_code' => $stateCode,
            'inter_state' => $interState,
            'peppol_tax_category' => $peppolTaxCategory,
            'reverse_charge_applied' => $reverseChargeApplied,
        ], JSON_THROW_ON_ERROR);

        if ($cache !== null) {
            $cached = $cache->get($cacheKey);
            if ($cached !== null) {
                /** @var list<array{code: string, rate: string, amount: string}> $cachedBreakdown */
                $cachedBreakdown = is_array($cached['tax_breakdown'] ?? null) ? $cached['tax_breakdown'] : [];
                return [
                    'line_id' => $lineId,
                    'source_currency' => $sourceCurrency,
                    'target_currency' => $targetCurrency,
                    'net_source' => (string) $cached['net_source'],
                    'fx_rate' => (string) $cached['fx_rate'],
                    'net_target' => (string) $cached['net_target'],
                    'tax_rate' => (string) $cached['tax_rate'],
                    'tax_target' => (string) $cached['tax_target'],
                    'gross_target' => (string) $cached['gross_target'],
                    'tax_breakdown' => $cachedBreakdown,
                    'peppol_tax_category' => (string) $cached['peppol_tax_category'],
                    'reverse_charge_applied' => (bool) $cached['reverse_charge_applied'],
                    'cache_hit' => true,
                ];
            }
        }

        $fxRate = $this->resolveFxRate($sourceCurrency, $targetCurrency, $fxRateOverride);
        $netTargetRaw = BcMathDecimal::mul($netSource, $fxRate, BcMathDecimal::SCALE);
        $netTarget = BcMathDecimal::roundHalfUp($netTargetRaw, $targetMinorUnits);

        [$taxRate, $componentSpecs] = $this->resolveTaxRules(
            $taxRegime,
            $countryCode,
            $stateCode,
            $interState,
            $peppolTaxCategory,
            $reverseChargeApplied
        );

        $taxBreakdown = [];
        $taxTarget = BcMathDecimal::normalize('0', $targetMinorUnits);

        foreach ($componentSpecs as $spec) {
            $componentRaw = BcMathDecimal::mul($netTarget, $spec['rate'], BcMathDecimal::SCALE);
            $componentAmount = BcMathDecimal::roundHalfUp($componentRaw, $targetMinorUnits);
            $taxBreakdown[] = [
                'code' => $spec['code'],
                'rate' => $spec['rate'],
                'amount' => $componentAmount,
            ];
            $taxTarget = BcMathDecimal::add($taxTarget, $componentAmount, $targetMinorUnits);
        }

        $grossTarget = BcMathDecimal::add($netTarget, $taxTarget, $targetMinorUnits);

        $computed = [
            'net_source' => $netSource,
            'fx_rate' => $fxRate,
            'net_target' => $netTarget,
            'tax_rate' => $taxRate,
            'tax_target' => $taxTarget,
            'gross_target' => $grossTarget,
            'tax_breakdown' => $taxBreakdown,
            'peppol_tax_category' => $peppolTaxCategory,
            'reverse_charge_applied' => $reverseChargeApplied,
        ];

        if ($cache !== null) {
            $cache->put($cacheKey, $computed);
        }

        return [
            'line_id' => $lineId,
            'source_currency' => $sourceCurrency,
            'target_currency' => $targetCurrency,
            'net_source' => $netSource,
            'fx_rate' => $fxRate,
            'net_target' => $netTarget,
            'tax_rate' => $taxRate,
            'tax_target' => $taxTarget,
            'gross_target' => $grossTarget,
            'tax_breakdown' => $taxBreakdown,
            'peppol_tax_category' => $peppolTaxCategory,
            'reverse_charge_applied' => $reverseChargeApplied,
            'cache_hit' => false,
        ];
    }

    /**
     * @param array<string, mixed> $lineItem
     */
    private function resolveNetSource(array $lineItem, int $sourceMinorUnits): string
    {
        if (array_key_exists('unit_price', $lineItem) && $lineItem['unit_price'] !== null) {
            $unitPriceRaw = $lineItem['unit_price'];
            if (!is_string($unitPriceRaw) && !is_int($unitPriceRaw) && !is_float($unitPriceRaw)) {
                throw new DomainException('Line item unit_price must be a valid decimal.', 'INVALID_LINE_ITEM', 422);
            }
            $quantityRaw = $lineItem['quantity'] ?? '1';
            if (!is_string($quantityRaw) && !is_int($quantityRaw) && !is_float($quantityRaw)) {
                throw new DomainException('Line item quantity must be a valid decimal.', 'INVALID_LINE_ITEM', 422);
            }

            $unitPrice = BcMathDecimal::normalize($unitPriceRaw, BcMathDecimal::SCALE);
            $quantity = BcMathDecimal::normalize($quantityRaw, BcMathDecimal::SCALE);
            $subtotal = BcMathDecimal::mul($quantity, $unitPrice, BcMathDecimal::SCALE);

            if (array_key_exists('discount_amount', $lineItem) && $lineItem['discount_amount'] !== null) {
                $discountRaw = $lineItem['discount_amount'];
                if (!is_string($discountRaw) && !is_int($discountRaw) && !is_float($discountRaw)) {
                    throw new DomainException('Line item discount_amount must be a valid decimal.', 'INVALID_LINE_ITEM', 422);
                }
                $discount = BcMathDecimal::normalize($discountRaw, BcMathDecimal::SCALE);
                $subtotal = BcMathDecimal::sub($subtotal, $discount, BcMathDecimal::SCALE);
            }

            if (BcMathDecimal::compare($subtotal, '0', BcMathDecimal::SCALE) < 0) {
                throw new DomainException('Line discount_amount cannot exceed line subtotal.', 'INVALID_DISCOUNT_AMOUNT', 422);
            }

            return BcMathDecimal::roundHalfUp($subtotal, $sourceMinorUnits);
        }

        if (array_key_exists('amount', $lineItem) && $lineItem['amount'] !== null) {
            $amountRaw = $lineItem['amount'];
            if (!is_string($amountRaw) && !is_int($amountRaw) && !is_float($amountRaw)) {
                throw new DomainException('Line item amount must be a valid decimal.', 'INVALID_LINE_ITEM', 422);
            }
            $amount = BcMathDecimal::normalize($amountRaw, BcMathDecimal::SCALE);
            if (array_key_exists('discount_amount', $lineItem) && $lineItem['discount_amount'] !== null) {
                $discountRaw = $lineItem['discount_amount'];
                if (!is_string($discountRaw) && !is_int($discountRaw) && !is_float($discountRaw)) {
                    throw new DomainException('Line item discount_amount must be a valid decimal.', 'INVALID_LINE_ITEM', 422);
                }
                $discount = BcMathDecimal::normalize($discountRaw, BcMathDecimal::SCALE);
                $amount = BcMathDecimal::sub($amount, $discount, BcMathDecimal::SCALE);
            }
            if (BcMathDecimal::compare($amount, '0', BcMathDecimal::SCALE) < 0) {
                throw new DomainException('Line discount_amount cannot exceed line amount.', 'INVALID_DISCOUNT_AMOUNT', 422);
            }

            return BcMathDecimal::roundHalfUp($amount, $sourceMinorUnits);
        }

        throw new DomainException(
            'Line item must specify either unit_price or amount.',
            'INVALID_LINE_ITEM',
            422
        );
    }

    /**
     * @return array{0: string, 1: list<array{code: string, rate: string}>}
     */
    private function resolveTaxRules(
        string $taxRegime,
        string $countryCode,
        string $stateCode,
        bool $interState,
        string $peppolTaxCategory,
        bool $reverseChargeApplied
    ): array {
        if ($reverseChargeApplied || in_array($peppolTaxCategory, self::ZERO_RATE_PEPPOL_CATEGORIES, true)) {
            return ['0.0000', []];
        }

        switch ($taxRegime) {
            case 'EU_VAT':
                $rate = self::EU_VAT_RATES[$countryCode] ?? '0.2000';
                return [$rate, [['code' => 'VAT', 'rate' => $rate]]];

            case 'IN_GST':
                if ($interState) {
                    return ['0.1800', [['code' => 'IGST', 'rate' => '0.1800']]];
                }
                return [
                    '0.1800',
                    [
                        ['code' => 'CGST', 'rate' => '0.0900'],
                        ['code' => 'SGST', 'rate' => '0.0900'],
                    ],
                ];

            case 'UK_VAT':
                return ['0.2000', [['code' => 'VAT', 'rate' => '0.2000']]];

            case 'AU_GST':
                return ['0.1000', [['code' => 'GST', 'rate' => '0.1000']]];

            case 'SG_GST':
                return ['0.0900', [['code' => 'GST', 'rate' => '0.0900']]];

            case 'CA_GST_HST':
                if ($stateCode === 'ON' || $stateCode === 'CA-ON') {
                    return ['0.1300', [['code' => 'HST', 'rate' => '0.1300']]];
                }
                return ['0.0500', [['code' => 'GST', 'rate' => '0.0500']]];

            case 'US_SALES':
                $normalizedState = str_starts_with($stateCode, 'US-') ? substr($stateCode, 3) : $stateCode;
                $rate = self::US_SALES_TAX_RATES[$normalizedState] ?? '0.0700';
                if (BcMathDecimal::compare($rate, '0', 4) === 0) {
                    return ['0.0000', []];
                }
                return [$rate, [['code' => 'SALES_TAX', 'rate' => $rate]]];

            case 'EXEMPT':
                return ['0.0000', []];

            default:
                throw new DomainException(
                    sprintf('Unsupported tax regime: %s', $taxRegime),
                    'UNSUPPORTED_TAX_REGIME',
                    422,
                    ['tax_regime' => $taxRegime]
                );
        }
    }
}
