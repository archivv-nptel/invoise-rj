<?php

declare(strict_types=1);

namespace Core\Accounting;

final class AbiLensRegistry
{
    public const PROVIDER_XERO = 'xero';

    public const PROVIDER_QUICKBOOKS = 'quickbooks';

    public const PROVIDER_TALLY = 'tally';

    /** @var array<string, string> */
    public const LENS_VERSIONS = [
        self::PROVIDER_XERO => 'xero.v2',
        self::PROVIDER_QUICKBOOKS => 'quickbooks.v3',
        self::PROVIDER_TALLY => 'tally.xml.v1',
    ];

    /**
     * @return list<string>
     */
    public function supportedProviders(): array
    {
        return array_keys(self::LENS_VERSIONS);
    }

    /**
     * @return array<string, string>
     */
    public function lensVersions(): array
    {
        return self::LENS_VERSIONS;
    }

    public function resolveLensVersion(string $provider, ?string $requestedVersion = null): string
    {
        $normalizedProvider = strtolower(trim($provider));
        if (!isset(self::LENS_VERSIONS[$normalizedProvider])) {
            throw DomainException::unprocessable(
                'UNSUPPORTED_PROVIDER',
                sprintf('Unsupported accounting provider "%s".', $provider),
                ['supported_providers' => $this->supportedProviders()]
            );
        }

        $expectedVersion = self::LENS_VERSIONS[$normalizedProvider];
        if ($requestedVersion !== null && trim($requestedVersion) !== '' && trim($requestedVersion) !== $expectedVersion) {
            throw DomainException::unprocessable(
                'UNSUPPORTED_LENS_VERSION',
                sprintf(
                    'Lens version "%s" is not valid for provider "%s" (expected "%s").',
                    $requestedVersion,
                    $normalizedProvider,
                    $expectedVersion
                ),
                ['provider' => $normalizedProvider, 'expected_lens_version' => $expectedVersion]
            );
        }

        return $expectedVersion;
    }

    /**
     * Translate canonical invoice/ledger document into provider-specific payload via versioned ABI lens.
     *
     * @param array<string, mixed> $canonicalDocument
     *
     * @return array<string, mixed>
     */
    public function transform(string $provider, array $canonicalDocument, ?string $requestedLensVersion = null): array
    {
        $normalizedProvider = strtolower(trim($provider));
        $lensVersion = $this->resolveLensVersion($normalizedProvider, $requestedLensVersion);

        $invoiceNumber = (string) ($canonicalDocument['invoice_number'] ?? '');
        $issueDate = (string) ($canonicalDocument['issue_date'] ?? gmdate('Y-m-d'));
        $dueDate = (string) ($canonicalDocument['due_date'] ?? $issueDate);
        $currency = strtoupper((string) ($canonicalDocument['currency'] ?? 'USD'));
        $customerName = (string) ($canonicalDocument['customer_name'] ?? 'Default Customer');

        /** @var list<array{description: string, account_code: string, quantity: float, unit_amount: float, tax_rate: float}> $lines */
        $lines = $this->normalizeLines($canonicalDocument['lines'] ?? []);

        $subtotal = 0.0;
        $taxTotal = 0.0;
        foreach ($lines as $line) {
            $lineNet = round($line['quantity'] * $line['unit_amount'], 2);
            $lineTax = round($lineNet * ($line['tax_rate'] / 100.0), 2);
            $subtotal += $lineNet;
            $taxTotal += $lineTax;
        }
        $subtotal = round($subtotal, 2);
        $taxTotal = round($taxTotal, 2);
        $grandTotal = round($subtotal + $taxTotal, 2);

        $mapped = match ($lensVersion) {
            'xero.v2' => $this->mapXeroV2(
                $invoiceNumber,
                $issueDate,
                $dueDate,
                $currency,
                $customerName,
                $lines,
                $subtotal,
                $taxTotal,
                $grandTotal
            ),
            'quickbooks.v3' => $this->mapQuickBooksV3(
                $invoiceNumber,
                $issueDate,
                $dueDate,
                $currency,
                $customerName,
                $lines,
                $subtotal,
                $taxTotal,
                $grandTotal
            ),
            'tally.xml.v1' => $this->mapTallyXmlV1(
                $invoiceNumber,
                $issueDate,
                $currency,
                $customerName,
                $lines,
                $grandTotal
            ),
            default => throw DomainException::unprocessable(
                'UNSUPPORTED_LENS_VERSION',
                sprintf('No ABI lens registered for "%s".', $lensVersion)
            ),
        };

        return [
            'provider' => $normalizedProvider,
            'lens_version' => $lensVersion,
            'invoice_number' => $invoiceNumber,
            'currency' => $currency,
            'subtotal' => $subtotal,
            'tax_total' => $taxTotal,
            'canonical_total' => $grandTotal,
            'line_count' => count($lines),
            'mapped_payload' => $mapped,
        ];
    }

    /**
     * @return list<array{description: string, account_code: string, quantity: float, unit_amount: float, tax_rate: float}>
     */
    private function normalizeLines(mixed $rawLines): array
    {
        if (!is_array($rawLines) || $rawLines === []) {
            throw DomainException::unprocessable('INVALID_LINES', 'At least one invoice/journal line is required.');
        }

        $normalized = [];
        foreach ($rawLines as $rawLine) {
            if (!is_array($rawLine)) {
                continue;
            }
            $normalized[] = [
                'description' => (string) ($rawLine['description'] ?? 'Line Item'),
                'account_code' => (string) ($rawLine['account_code'] ?? '200'),
                'quantity' => (float) ($rawLine['quantity'] ?? 1.0),
                'unit_amount' => (float) ($rawLine['unit_amount'] ?? 0.0),
                'tax_rate' => (float) ($rawLine['tax_rate'] ?? 0.0),
            ];
        }

        if ($normalized === []) {
            throw DomainException::unprocessable('INVALID_LINES', 'At least one valid invoice/journal line is required.');
        }

        return $normalized;
    }

    /**
     * @param list<array{description: string, account_code: string, quantity: float, unit_amount: float, tax_rate: float}> $lines
     *
     * @return array<string, mixed>
     */
    private function mapXeroV2(
        string $invoiceNumber,
        string $issueDate,
        string $dueDate,
        string $currency,
        string $customerName,
        array $lines,
        float $subtotal,
        float $taxTotal,
        float $grandTotal
    ): array {
        $xeroLines = [];
        foreach ($lines as $line) {
            $lineAmount = round($line['quantity'] * $line['unit_amount'], 2);
            $xeroLines[] = [
                'Description' => $line['description'],
                'Quantity' => $line['quantity'],
                'UnitAmount' => $line['unit_amount'],
                'AccountCode' => $line['account_code'],
                'TaxType' => $line['tax_rate'] > 0.0 ? 'OUTPUT2' : 'NONE',
                'LineAmount' => $lineAmount,
            ];
        }

        return [
            'LensVersion' => 'xero.v2',
            'Type' => 'ACCREC',
            'InvoiceNumber' => $invoiceNumber,
            'Contact' => ['Name' => $customerName],
            'Date' => $issueDate,
            'DueDate' => $dueDate,
            'CurrencyCode' => $currency,
            'LineAmountTypes' => 'Exclusive',
            'Status' => 'AUTHORISED',
            'LineItems' => $xeroLines,
            'SubTotal' => $subtotal,
            'TotalTax' => $taxTotal,
            'Total' => $grandTotal,
        ];
    }

    /**
     * @param list<array{description: string, account_code: string, quantity: float, unit_amount: float, tax_rate: float}> $lines
     *
     * @return array<string, mixed>
     */
    private function mapQuickBooksV3(
        string $invoiceNumber,
        string $issueDate,
        string $dueDate,
        string $currency,
        string $customerName,
        array $lines,
        float $subtotal,
        float $taxTotal,
        float $grandTotal
    ): array {
        $qboLines = [];
        $lineNum = 1;
        foreach ($lines as $line) {
            $lineAmount = round($line['quantity'] * $line['unit_amount'], 2);
            $qboLines[] = [
                'LineNum' => $lineNum,
                'Description' => $line['description'],
                'Amount' => $lineAmount,
                'DetailType' => 'SalesItemLineDetail',
                'SalesItemLineDetail' => [
                    'Qty' => $line['quantity'],
                    'UnitPrice' => $line['unit_amount'],
                    'ItemAccountRef' => ['value' => $line['account_code']],
                ],
            ];
            $lineNum++;
        }

        return [
            'LensVersion' => 'quickbooks.v3',
            'DocNumber' => $invoiceNumber,
            'TxnDate' => $issueDate,
            'DueDate' => $dueDate,
            'CurrencyRef' => ['value' => $currency],
            'CustomerRef' => ['name' => $customerName],
            'Line' => $qboLines,
            'TxnTaxDetail' => ['TotalTax' => $taxTotal],
            'SubTotalAmt' => $subtotal,
            'TotalAmt' => $grandTotal,
        ];
    }

    /**
     * @param list<array{description: string, account_code: string, quantity: float, unit_amount: float, tax_rate: float}> $lines
     *
     * @return array<string, mixed>
     */
    private function mapTallyXmlV1(
        string $invoiceNumber,
        string $issueDate,
        string $currency,
        string $customerName,
        array $lines,
        float $grandTotal
    ): array {
        $tallyDate = str_replace('-', '', $issueDate);
        $escapedParty = htmlspecialchars($customerName, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $escapedVoucher = htmlspecialchars($invoiceNumber, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $escapedCurrency = htmlspecialchars($currency, ENT_XML1 | ENT_QUOTES, 'UTF-8');

        $ledgerEntriesXml = sprintf(
            '<ALLLEDGERENTRIES.LIST><LEDGERNAME>%s</LEDGERNAME><ISDEEMEDPOSITIVE>Yes</ISDEEMEDPOSITIVE><AMOUNT>-%.2f</AMOUNT></ALLLEDGERENTRIES.LIST>',
            $escapedParty,
            $grandTotal
        );

        foreach ($lines as $line) {
            $lineTotal = round($line['quantity'] * $line['unit_amount'] * (1.0 + ($line['tax_rate'] / 100.0)), 2);
            $escapedLedger = htmlspecialchars('Sales-' . $line['account_code'], ENT_XML1 | ENT_QUOTES, 'UTF-8');
            $ledgerEntriesXml .= sprintf(
                '<ALLLEDGERENTRIES.LIST><LEDGERNAME>%s</LEDGERNAME><ISDEEMEDPOSITIVE>No</ISDEEMEDPOSITIVE><AMOUNT>%.2f</AMOUNT></ALLLEDGERENTRIES.LIST>',
                $escapedLedger,
                $lineTotal
            );
        }

        $xml = sprintf(
            '<?xml version="1.0" encoding="UTF-8"?>'
            . '<ENVELOPE><HEADER><TALLYREQUEST>Import Data</TALLYREQUEST></HEADER>'
            . '<BODY><IMPORTDATA><REQUESTDESC><REPORTNAME>Vouchers</REPORTNAME></REQUESTDESC>'
            . '<REQUESTDATA><TALLYMESSAGE>'
            . '<VOUCHER VCHTYPE="Sales" ACTION="Create">'
            . '<DATE>%s</DATE><VOUCHERNUMBER>%s</VOUCHERNUMBER><PARTYLEDGERNAME>%s</PARTYLEDGERNAME>'
            . '<CURRENCY>%s</CURRENCY>%s'
            . '</VOUCHER></TALLYMESSAGE></REQUESTDATA></IMPORTDATA></BODY></ENVELOPE>',
            htmlspecialchars($tallyDate, ENT_XML1 | ENT_QUOTES, 'UTF-8'),
            $escapedVoucher,
            $escapedParty,
            $escapedCurrency,
            $ledgerEntriesXml
        );

        return [
            'lens_version' => 'tally.xml.v1',
            'voucher_type' => 'Sales',
            'voucher_number' => $invoiceNumber,
            'party_ledger_name' => $customerName,
            'tally_date' => $tallyDate,
            'currency' => $currency,
            'amount' => $grandTotal,
            'xml_payload' => $xml,
        ];
    }
}
