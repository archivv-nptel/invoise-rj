<?php

declare(strict_types=1);

namespace Core\R26;

class HybridDealExtractor
{
    private const CALC_SCALE = 4;
    private const OUTPUT_SCALE = 2;

    private SourceSpanGrounder $grounder;

    private ConfidenceCalibrator $calibrator;

    public function __construct(
        ?SourceSpanGrounder $grounder = null,
        ?ConfidenceCalibrator $calibrator = null
    ) {
        $this->grounder = $grounder ?? new SourceSpanGrounder();
        $this->calibrator = $calibrator ?? new ConfidenceCalibrator();
    }

    /**
     * @param array<string, mixed> $dealPayload
     * @param ?array<string, mixed> $r38ModelOutput
     * @return array{
     *     invoice_draft: array<string, mixed>,
     *     line_items: list<array<string, mixed>>,
     *     totals: array<string, mixed>,
     *     grounding: array<string, mixed>,
     *     calibration: array<string, mixed>,
     *     schema_compliant: bool,
     *     extraction_engine: 'r38_hybrid'|'heuristic_deterministic'
     * }
     */
    public function extract(array $dealPayload, ?array $r38ModelOutput = null): array
    {
        $deal = $this->unwrapDealPayload($dealPayload);
        $usedR38 = $r38ModelOutput !== null && $r38ModelOutput !== [];
        $r38 = $usedR38 ? $r38ModelOutput : [];

        $notes = $this->extractTextValue($r38, $deal, ['notes', 'public_notes'], '');
        $rawText = $this->extractTextValue($r38, $deal, ['source_text', 'raw_text', 'deal_text', 'description'], '');
        $combinedText = trim($rawText . "\n" . $notes);

        $dealId = $this->extractTextValue($r38, $deal, ['deal_id', 'external_deal_id', 'id'], '');
        $accountName = $this->extractTextValue($r38, $deal, ['account_name', 'customer_name', 'company_name', 'client_name'], '');
        if ($accountName === '' && $combinedText !== '') {
            $accountName = $this->parseAccountFromText($combinedText);
        }

        $contactEmail = $this->extractTextValue($r38, $deal, ['contact_email', 'customer_email', 'billing_email', 'email'], '');
        if ($contactEmail === '' && $combinedText !== '') {
            $contactEmail = $this->parseEmailFromText($combinedText);
        }

        $currencyRaw = $this->extractTextValue($r38, $deal, ['currency', 'currency_code'], '');
        if ($currencyRaw === '' && $combinedText !== '') {
            $currencyRaw = $this->parseCurrencyFromText($combinedText);
        }
        $currency = $currencyRaw !== '' ? strtoupper($currencyRaw) : 'USD';

        $poNumber = $this->extractTextValue($r38, $deal, ['po_number', 'purchase_order'], '');
        if ($poNumber === '' && $combinedText !== '') {
            $poNumber = $this->parsePoNumberFromText($combinedText);
        }

        $paymentTermsDays = $this->extractIntValue($r38, $deal, ['payment_terms_days', 'net_days'], -1);
        if ($paymentTermsDays < 0) {
            $paymentTermsDays = $this->parsePaymentTermsFromText($combinedText);
        }

        $discountPct4 = $this->clampPercentage(
            $this->toBcDecimal($this->extractScalarValue($r38, $deal, ['discount_pct', 'discount_percent'], '0'))
        );
        $taxRatePct4 = $this->clampPercentage(
            $this->toBcDecimal($this->extractScalarValue($r38, $deal, ['tax_rate_pct', 'tax_rate', 'vat_pct'], '0'))
        );

        $rawLineItems = $this->resolveRawLineItems($r38, $deal, $combinedText);
        $canonicalLineItems = [];
        $subtotal4 = '0.0000';

        foreach ($rawLineItems as $index => $item) {
            $description = is_string($item['description'] ?? null) && trim($item['description']) !== ''
                ? trim($item['description'])
                : 'CRM Deal Line Item ' . (string) ($index + 1);
            $sku = is_string($item['sku'] ?? null) ? trim($item['sku']) : '';
            $quantity4 = $this->toBcDecimal($item['quantity'] ?? '1');
            if (bccomp($quantity4, '0.0000', self::CALC_SCALE) < 0) {
                $quantity4 = '0.0000';
            }

            $unitPrice4 = $this->toBcDecimal($item['unit_price'] ?? ($item['price'] ?? '0'));
            if (bccomp($unitPrice4, '0.0000', self::CALC_SCALE) < 0) {
                $unitPrice4 = '0.0000';
            }

            $lineSubtotal4 = bcmul($quantity4, $unitPrice4, self::CALC_SCALE);
            $lineSubtotal2 = $this->bcRoundHalfUp($lineSubtotal4, self::OUTPUT_SCALE);
            $subtotal4 = bcadd($subtotal4, $lineSubtotal4, self::CALC_SCALE);

            $canonicalLineItems[] = [
                'sku' => $sku,
                'description' => $description,
                'quantity' => $quantity4,
                'unit_price' => $this->bcRoundHalfUp($unitPrice4, self::OUTPUT_SCALE),
                'line_subtotal' => $lineSubtotal2,
            ];
        }

        $subtotal2 = '0.00';
        foreach ($canonicalLineItems as $canonicalItem) {
            $subtotal2 = bcadd($subtotal2, (string) $canonicalItem['line_subtotal'], self::OUTPUT_SCALE);
        }
        $discountAmount4 = bcdiv(bcmul($subtotal2, $discountPct4, self::CALC_SCALE), '100', self::CALC_SCALE);
        $discountAmount2 = $this->bcRoundHalfUp($discountAmount4, self::OUTPUT_SCALE);

        $taxableBase2 = bcsub($subtotal2, $discountAmount2, self::OUTPUT_SCALE);
        if (bccomp($taxableBase2, '0.00', self::OUTPUT_SCALE) < 0) {
            $taxableBase2 = '0.00';
        }

        $taxAmount4 = bcdiv(bcmul($taxableBase2, $taxRatePct4, self::CALC_SCALE), '100', self::CALC_SCALE);
        $taxAmount2 = $this->bcRoundHalfUp($taxAmount4, self::OUTPUT_SCALE);

        $grandTotal2 = bcadd($taxableBase2, $taxAmount2, self::OUTPUT_SCALE);

        $totals = [
            'currency' => $currency,
            'subtotal' => $subtotal2,
            'discount_pct' => $this->bcRoundHalfUp($discountPct4, self::OUTPUT_SCALE),
            'discount_amount' => $discountAmount2,
            'taxable_subtotal' => $taxableBase2,
            'tax_rate_pct' => $this->bcRoundHalfUp($taxRatePct4, self::OUTPUT_SCALE),
            'tax_amount' => $taxAmount2,
            'total' => $grandTotal2,
            'precision_scale' => self::CALC_SCALE,
            'rounding_mode' => 'HALF_UP',
        ];

        $invoiceDraft = [
            'external_deal_id' => $dealId,
            'client' => [
                'name' => $accountName,
                'contact_email' => $contactEmail,
            ],
            'currency_code' => $currency,
            'po_number' => $poNumber,
            'payment_terms_days' => $paymentTermsDays,
            'discount_pct' => $totals['discount_pct'],
            'tax_rate_pct' => $totals['tax_rate_pct'],
            'line_items' => $canonicalLineItems,
            'subtotal' => $totals['subtotal'],
            'discount_amount' => $totals['discount_amount'],
            'tax_amount' => $totals['tax_amount'],
            'total_amount' => $totals['total'],
            'public_notes' => $notes,
        ];

        $sourceText = $this->buildSourceText($deal, $rawText, $notes);
        $fieldsToGround = [
            'deal_id' => $dealId,
            'account_name' => $accountName,
            'contact_email' => $contactEmail,
            'currency' => $currency,
            'po_number' => $poNumber,
        ];
        foreach ($canonicalLineItems as $idx => $lineItem) {
            $fieldsToGround['line_items.' . (string) $idx . '.description'] = (string) $lineItem['description'];
            $fieldsToGround['line_items.' . (string) $idx . '.unit_price'] = (string) $lineItem['unit_price'];
        }

        $grounding = $this->grounder->ground($sourceText, $fieldsToGround);

        $schemaCompliant = $dealId !== ''
            && $accountName !== ''
            && count($canonicalLineItems) > 0
            && preg_match('/^[A-Z]{3}\z/', $currency) === 1;

        $rawScore = $this->computeRawScore($r38, $usedR38, $schemaCompliant, $contactEmail !== '', $poNumber !== '');
        $calibration = $this->calibrator->calibrate(
            $rawScore,
            (float) $grounding['grounded_ratio'],
            $schemaCompliant,
            !$usedR38
        );

        return [
            'invoice_draft' => $invoiceDraft,
            'line_items' => $canonicalLineItems,
            'totals' => $totals,
            'grounding' => $grounding,
            'calibration' => $calibration,
            'schema_compliant' => $schemaCompliant,
            'extraction_engine' => $usedR38 ? 'r38_hybrid' : 'heuristic_deterministic',
        ];
    }

    /**
     * @param array<string, mixed> $dealPayload
     * @return array<string, mixed>
     */
    private function unwrapDealPayload(array $dealPayload): array
    {
        $nested = $dealPayload['crm_deal'] ?? null;
        if (!is_array($nested)) {
            return $dealPayload;
        }

        $merged = $dealPayload;
        unset($merged['crm_deal']);

        foreach ($nested as $key => $value) {
            $merged[(string) $key] = $value;
        }

        return $merged;
    }

    /**
     * @param array<string, mixed> $primary
     * @param array<string, mixed> $secondary
     * @param list<string> $keys
     */
    private function extractTextValue(array $primary, array $secondary, array $keys, string $default): string
    {
        foreach ($keys as $key) {
            if (isset($primary[$key]) && is_string($primary[$key]) && trim($primary[$key]) !== '') {
                return trim($primary[$key]);
            }
        }

        foreach ($keys as $key) {
            if (isset($secondary[$key]) && is_string($secondary[$key]) && trim($secondary[$key]) !== '') {
                return trim($secondary[$key]);
            }
        }

        return $default;
    }

    /**
     * @param array<string, mixed> $primary
     * @param array<string, mixed> $secondary
     * @param list<string> $keys
     */
    private function extractIntValue(array $primary, array $secondary, array $keys, int $default): int
    {
        foreach ($keys as $key) {
            if (isset($primary[$key]) && is_numeric($primary[$key])) {
                return (int) $primary[$key];
            }
        }

        foreach ($keys as $key) {
            if (isset($secondary[$key]) && is_numeric($secondary[$key])) {
                return (int) $secondary[$key];
            }
        }

        return $default;
    }

    /**
     * @param array<string, mixed> $primary
     * @param array<string, mixed> $secondary
     * @param list<string> $keys
     */
    private function extractScalarValue(array $primary, array $secondary, array $keys, string $default): mixed
    {
        foreach ($keys as $key) {
            if (array_key_exists($key, $primary) && $primary[$key] !== null && $primary[$key] !== '') {
                return $primary[$key];
            }
        }

        foreach ($keys as $key) {
            if (array_key_exists($key, $secondary) && $secondary[$key] !== null && $secondary[$key] !== '') {
                return $secondary[$key];
            }
        }

        return $default;
    }

    /**
     * @param array<string, mixed> $r38
     * @param array<string, mixed> $deal
     * @return list<array<string, mixed>>
     */
    private function resolveRawLineItems(array $r38, array $deal, string $combinedText): array
    {
        $candidateItems = null;
        if (isset($r38['line_items']) && is_array($r38['line_items']) && $r38['line_items'] !== []) {
            $candidateItems = $r38['line_items'];
        } elseif (isset($deal['line_items']) && is_array($deal['line_items']) && $deal['line_items'] !== []) {
            $candidateItems = $deal['line_items'];
        }

        if ($candidateItems !== null) {
            $normalized = [];
            foreach ($candidateItems as $item) {
                if (is_array($item)) {
                    $normalized[] = $item;
                }
            }
            if ($normalized !== []) {
                return $normalized;
            }
        }

        $fallbackAmount = $this->extractScalarValue($r38, $deal, ['amount', 'deal_value', 'total_amount'], '');
        if ($fallbackAmount !== '' && is_numeric($fallbackAmount)) {
            return [[
                'description' => $this->extractTextValue($r38, $deal, ['deal_name', 'title'], 'CRM Deal Contract'),
                'quantity' => '1',
                'unit_price' => (string) $fallbackAmount,
            ]];
        }

        if ($combinedText !== '' && preg_match('/\$\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)/', $combinedText, $matches) === 1) {
            $parsedPrice = str_replace(',', '', $matches[1]);

            return [[
                'description' => 'CRM Deal Services',
                'quantity' => '1',
                'unit_price' => $parsedPrice,
            ]];
        }

        return [];
    }

    private function parseAccountFromText(string $text): string
    {
        if (preg_match('/(?:Account|Client|Company)\s*:\s*([A-Za-z0-9 &.,_-]{2,80})/i', $text, $matches) === 1) {
            return trim($matches[1]);
        }

        return '';
    }

    private function parseEmailFromText(string $text): string
    {
        if (preg_match('/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/', $text, $matches) === 1) {
            return strtolower($matches[0]);
        }

        return '';
    }

    private function parseCurrencyFromText(string $text): string
    {
        if (preg_match('/\b(USD|EUR|GBP|CAD|AUD|INR|JPY|CHF|SGD)\b/', $text, $matches) === 1) {
            return $matches[1];
        }

        return 'USD';
    }

    private function parsePoNumberFromText(string $text): string
    {
        if (preg_match('/\bPO[#:\s-]*([A-Z0-9][A-Z0-9-]{2,31})\b/i', $text, $matches) === 1) {
            return 'PO-' . strtoupper(ltrim($matches[1], '-'));
        }

        return '';
    }

    private function parsePaymentTermsFromText(string $text): int
    {
        if (preg_match('/\bNet\s*(\d{1,3})\b/i', $text, $matches) === 1) {
            $days = (int) $matches[1];
            if ($days >= 0 && $days <= 365) {
                return $days;
            }
        }

        return 30;
    }

    /**
     * @param array<string, mixed> $deal
     */
    private function buildSourceText(array $deal, string $rawText, string $notes): string
    {
        $parts = [];
        if ($rawText !== '') {
            $parts[] = $rawText;
        }
        if ($notes !== '' && $notes !== $rawText) {
            $parts[] = $notes;
        }

        $serialized = json_encode($deal, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (is_string($serialized)) {
            $parts[] = $serialized;
        }

        return implode("\n", $parts);
    }

    /**
     * @param array<string, mixed> $r38
     */
    private function computeRawScore(
        array $r38,
        bool $usedR38,
        bool $schemaCompliant,
        bool $hasEmail,
        bool $hasPoNumber
    ): float {
        if ($usedR38 && isset($r38['confidence']) && is_numeric($r38['confidence'])) {
            return min(1.0, max(0.0, (float) $r38['confidence']));
        }

        if (!$schemaCompliant) {
            return 0.45;
        }

        $score = 0.80;
        if ($hasEmail) {
            $score += 0.06;
        }
        if ($hasPoNumber) {
            $score += 0.04;
        }

        return min(0.95, $score);
    }

    /**
     * @param int<0, max> $scale
     * @return numeric-string
     */
    private function toBcDecimal(mixed $value, int $scale = self::CALC_SCALE): string
    {
        if (is_int($value)) {
            return bcadd((string) $value, '0', $scale);
        }

        if (is_float($value)) {
            if (is_nan($value) || is_infinite($value)) {
                return bcadd('0', '0', $scale);
            }

            $formatted = sprintf('%.' . (string) $scale . 'F', $value);
            if (is_numeric($formatted)) {
                return bcadd($formatted, '0', $scale);
            }

            return bcadd('0', '0', $scale);
        }

        if (is_string($value)) {
            $cleaned = str_replace([',', '$', ' '], '', trim($value));
            if ($cleaned !== '' && preg_match('/^-?\d+(?:\.\d+)?\z/', $cleaned) === 1 && is_numeric($cleaned)) {
                return bcadd($cleaned, '0', $scale);
            }
        }

        return bcadd('0', '0', $scale);
    }

    /**
     * @param numeric-string $pct
     * @return numeric-string
     */
    private function clampPercentage(string $pct): string
    {
        if (bccomp($pct, '0.0000', self::CALC_SCALE) < 0) {
            return '0.0000';
        }
        if (bccomp($pct, '100.0000', self::CALC_SCALE) > 0) {
            return '100.0000';
        }

        return $pct;
    }

    /**
     * @param numeric-string $value
     * @param int<0, max> $scale
     * @return numeric-string
     */
    private function bcRoundHalfUp(string $value, int $scale = self::OUTPUT_SCALE): string
    {
        $halfStep = '0.' . str_repeat('0', $scale) . '5';
        $isNegative = bccomp($value, '0', self::CALC_SCALE) < 0;

        if ($isNegative) {
            $adjusted = bcsub($value, $halfStep, $scale + 2);
        } else {
            $adjusted = bcadd($value, $halfStep, $scale + 2);
        }

        return bcadd($adjusted, '0', $scale);
    }
}
