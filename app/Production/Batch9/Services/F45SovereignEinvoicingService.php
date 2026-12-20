<?php

declare(strict_types=1);

namespace App\Production\Batch9\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch9\Repositories\F45SovereignEinvoicingRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F45: Sovereign E-Invoicing Clearance Hub — Production Execution Kernel.
 *
 * Contract: Core-Unique (internal.core.v1)
 * Implements:
 *  - Multi-jurisdiction sovereign clearance validation (Peppol UBL 2.1, India GSTN IRN,
 *    Saudi ZATCA Phase 2, Italy SdI FatturaPA, EU ViDA)
 *  - Exact integer-cent arithmetic enforcement (subtotal_cents + tax_cents === total_cents)
 *  - Canonical UBL 2.1 XML envelope generation (XML-escaped), xml_sha256, HMAC-SHA256
 *    clearance_signature, deterministic IRN, and Base64 ZATCA/Peppol QR TLV payload
 *  - [SES-2] deterministic async clearance queue fallback when tenant/gov gateway is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F45SovereignEinvoicingService
{
    public const EVENT_TYPE = 'com.meridian.r20.sovereign_e_invoicing_clearance_hub.v1';
    public const SOURCE = '/api/v2/invoise_rj/einvoicing-clearance';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/sovereign-e-invoicing-clearance-hub';
    public const CONTRACT_VERSION = 'internal.core.v1';

    /**
     * Strict allowlist of supported sovereign e-invoicing schemes.
     *
     * @var list<string>
     */
    private const ALLOWED_SCHEMES = [
        'peppol_ubl_2_1',
        'in_gstn_irn',
        'sa_zatca_phase2',
        'it_sdi_fatturapa',
        'eu_vida',
    ];

    /**
     * Scheme -> human-readable jurisdiction label mapping.
     *
     * @var array<string, string>
     */
    private const SCHEME_JURISDICTIONS = [
        'peppol_ubl_2_1' => 'PEPPOL',
        'in_gstn_irn' => 'IN',
        'sa_zatca_phase2' => 'SA',
        'it_sdi_fatturapa' => 'IT',
        'eu_vida' => 'EU',
    ];

    public function __construct(
        private readonly F45SovereignEinvoicingRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                ['replayed' => true, 'status' => $existing['status']],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->buildClearanceResult($validated, $principal->tenantId, $degraded, $secret);
        $status = $degraded ? 'degraded_queued_clearance' : 'cleared';

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f45_' . bin2hex(random_bytes(10));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'scheme' => $validated['scheme'],
                'invoice_number' => $validated['invoice_number'],
                'irn' => $computed['irn'],
                'queued_for_clearance' => $computed['queued_for_clearance'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Sovereign e-invoicing clearance record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Sovereign e-invoicing clearance record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->buildClearanceResult($validated, $principal->tenantId, $degraded, $secret);
        $status = $degraded ? 'degraded_queued_clearance' : 'cleared';

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $status,
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'scheme' => $validated['scheme'],
                'irn' => $computed['irn'],
                'queued_for_clearance' => $computed['queued_for_clearance'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Sovereign e-invoicing clearance record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   invoice_number: string,
     *   scheme: string,
     *   seller_tax_id: string,
     *   buyer_tax_id: string,
     *   seller_name: string,
     *   buyer_name: string,
     *   issue_date: string,
     *   currency: string,
     *   subtotal_cents: int,
     *   tax_cents: int,
     *   total_cents: int
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $invoiceNumber = trim((string) ($payload['invoice_number'] ?? ''));
        if ($invoiceNumber === '' || strlen($invoiceNumber) > 64) {
            throw new ProdFeatureException(
                400,
                'INVALID_INVOICE_NUMBER',
                'invoice_number must be a non-empty string up to 64 characters.',
                retryable: false,
            );
        }

        $scheme = strtolower(trim((string) ($payload['scheme'] ?? '')));
        if (! in_array($scheme, self::ALLOWED_SCHEMES, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_SCHEME',
                'scheme must be one of: ' . implode(', ', self::ALLOWED_SCHEMES) . '.',
                retryable: false,
            );
        }

        $sellerTaxId = strtoupper(trim((string) ($payload['seller_tax_id'] ?? '')));
        if ($sellerTaxId === '' || strlen($sellerTaxId) > 64) {
            throw new ProdFeatureException(
                400,
                'INVALID_TAX_ID',
                'seller_tax_id must be a non-empty string up to 64 characters.',
                retryable: false,
            );
        }
        $this->assertSchemeTaxIdFormat($scheme, $sellerTaxId, 'seller_tax_id');

        $buyerTaxId = strtoupper(trim((string) ($payload['buyer_tax_id'] ?? '')));
        if ($buyerTaxId === '' || strlen($buyerTaxId) > 64) {
            throw new ProdFeatureException(
                400,
                'INVALID_BUYER_TAX_ID',
                'buyer_tax_id must be a non-empty string up to 64 characters.',
                retryable: false,
            );
        }

        $currency = strtoupper(trim((string) ($payload['currency'] ?? '')));
        if (preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_CURRENCY',
                'currency must be a 3-letter ISO-4217 code.',
                retryable: false,
            );
        }

        $subtotalCents = $this->parseRequiredIntCents($payload, 'subtotal_cents');
        if ($subtotalCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_SUBTOTAL', 'subtotal_cents must be > 0.', retryable: false);
        }

        $taxCents = $this->parseRequiredIntCents($payload, 'tax_cents');
        if ($taxCents < 0) {
            throw new ProdFeatureException(400, 'INVALID_TAX', 'tax_cents must be >= 0.', retryable: false);
        }

        $totalCents = $this->parseRequiredIntCents($payload, 'total_cents');
        if ($totalCents <= 0) {
            throw new ProdFeatureException(400, 'INVALID_TOTAL', 'total_cents must be > 0.', retryable: false);
        }

        if (($subtotalCents + $taxCents) !== $totalCents) {
            throw new ProdFeatureException(
                400,
                'TAX_TOTAL_MISMATCH',
                "Exact integer-cent mismatch: subtotal_cents ({$subtotalCents}) + tax_cents ({$taxCents}) !== total_cents ({$totalCents}).",
                retryable: false,
            );
        }

        $sellerName = trim((string) ($payload['seller_name'] ?? ('Seller ' . $sellerTaxId)));
        $buyerName = trim((string) ($payload['buyer_name'] ?? ('Buyer ' . $buyerTaxId)));
        $issueDate = trim((string) ($payload['issue_date'] ?? '2026-12-19'));
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $issueDate) !== 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_ISSUE_DATE',
                'issue_date must be formatted as YYYY-MM-DD.',
                retryable: false,
            );
        }

        return [
            'contract_version' => $contractVersion,
            'invoice_number' => $invoiceNumber,
            'scheme' => $scheme,
            'seller_tax_id' => $sellerTaxId,
            'buyer_tax_id' => $buyerTaxId,
            'seller_name' => $sellerName === '' ? ('Seller ' . $sellerTaxId) : $sellerName,
            'buyer_name' => $buyerName === '' ? ('Buyer ' . $buyerTaxId) : $buyerName,
            'issue_date' => $issueDate,
            'currency' => $currency,
            'subtotal_cents' => $subtotalCents,
            'tax_cents' => $taxCents,
            'total_cents' => $totalCents,
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function parseRequiredIntCents(array $payload, string $field): int
    {
        if (! array_key_exists($field, $payload) || ! is_numeric($payload[$field])) {
            throw new ProdFeatureException(
                400,
                'INVALID_AMOUNT',
                "{$field} must be an integer amount in minor units (cents).",
                retryable: false,
            );
        }

        $raw = $payload[$field];
        if (is_int($raw)) {
            return $raw;
        }
        if (is_float($raw) && floor($raw) !== $raw) {
            throw new ProdFeatureException(
                400,
                'INVALID_AMOUNT',
                "{$field} must be an exact integer amount in cents.",
                retryable: false,
            );
        }
        if (is_string($raw) && preg_match('/^-?\d+$/', trim($raw)) !== 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_AMOUNT',
                "{$field} must be an exact integer amount in cents.",
                retryable: false,
            );
        }

        return (int) $raw;
    }

    private function assertSchemeTaxIdFormat(string $scheme, string $taxId, string $field): void
    {
        if ($scheme === 'in_gstn_irn') {
            if (preg_match('/^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/', $taxId) !== 1) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TAX_ID',
                    "{$field} must be a valid 15-character Indian GSTIN for scheme in_gstn_irn.",
                    retryable: false,
                );
            }

            return;
        }

        if ($scheme === 'sa_zatca_phase2') {
            if (preg_match('/^3[0-9]{13}3$/', $taxId) !== 1) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TAX_ID',
                    "{$field} must be a 15-digit Saudi VAT number starting and ending with 3 for scheme sa_zatca_phase2.",
                    retryable: false,
                );
            }

            return;
        }

        if ($scheme === 'it_sdi_fatturapa') {
            if (preg_match('/^(?:IT)?[0-9]{11}$/', $taxId) !== 1) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_TAX_ID',
                    "{$field} must be an 11-digit Italian Partita IVA (optionally prefixed with IT) for scheme it_sdi_fatturapa.",
                    retryable: false,
                );
            }
        }
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   invoice_number: string,
     *   scheme: string,
     *   seller_tax_id: string,
     *   buyer_tax_id: string,
     *   seller_name: string,
     *   buyer_name: string,
     *   issue_date: string,
     *   currency: string,
     *   subtotal_cents: int,
     *   tax_cents: int,
     *   total_cents: int
     * }  $validated
     * @return array<string, mixed>
     */
    private function buildClearanceResult(
        array $validated,
        string $tenantId,
        bool $degraded,
        string $secret,
    ): array {
        $subtotalFormatted = $this->formatCents($validated['subtotal_cents']);
        $taxFormatted = $this->formatCents($validated['tax_cents']);
        $totalFormatted = $this->formatCents($validated['total_cents']);

        $xmlEnvelope = $this->buildCanonicalUblXml($validated, $subtotalFormatted, $taxFormatted, $totalFormatted);
        $xmlSha256 = hash('sha256', $xmlEnvelope);

        $irn = hash(
            'sha256',
            implode('|', [
                $tenantId,
                $validated['scheme'],
                $validated['invoice_number'],
                $validated['seller_tax_id'],
                $validated['buyer_tax_id'],
                $validated['currency'],
                (string) $validated['total_cents'],
                $validated['issue_date'],
            ]),
        );

        $clearanceSignature = hash_hmac(
            'sha256',
            $irn . '|' . $xmlSha256 . '|' . $validated['scheme'],
            $secret,
        );

        $qrTlvBase64 = $this->encodeQrTlvBase64([
            1 => $validated['seller_name'],
            2 => $validated['seller_tax_id'],
            3 => $validated['issue_date'] . 'T00:00:00Z',
            4 => $totalFormatted,
            5 => $taxFormatted,
            6 => $xmlSha256,
        ]);

        return [
            'contract_version' => $validated['contract_version'],
            'scheme' => $validated['scheme'],
            'jurisdiction' => self::SCHEME_JURISDICTIONS[$validated['scheme']],
            'invoice_number' => $validated['invoice_number'],
            'currency' => $validated['currency'],
            'subtotal_cents' => $validated['subtotal_cents'],
            'tax_cents' => $validated['tax_cents'],
            'total_cents' => $validated['total_cents'],
            'irn' => $irn,
            'ubl_xml' => $xmlEnvelope,
            'xml_sha256' => $xmlSha256,
            'clearance_signature' => $clearanceSignature,
            'qr_tlv_base64' => $qrTlvBase64,
            'degraded_fallback_used' => $degraded,
            'queued_for_clearance' => $degraded,
            'clearance_queue_status' => $degraded ? 'queued_async_retry' : 'cleared_sync',
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   invoice_number: string,
     *   scheme: string,
     *   seller_tax_id: string,
     *   buyer_tax_id: string,
     *   seller_name: string,
     *   buyer_name: string,
     *   issue_date: string,
     *   currency: string,
     *   subtotal_cents: int,
     *   tax_cents: int,
     *   total_cents: int
     * }  $validated
     */
    private function buildCanonicalUblXml(
        array $validated,
        string $subtotalFormatted,
        string $taxFormatted,
        string $totalFormatted,
    ): string {
        $esc = static fn (string $value): string => htmlspecialchars($value, ENT_XML1 | ENT_QUOTES, 'UTF-8');

        return '<?xml version="1.0" encoding="UTF-8"?>'
            . '<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"'
            . ' xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"'
            . ' xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">'
            . '<cbc:UBLVersionID>2.1</cbc:UBLVersionID>'
            . '<cbc:CustomizationID>' . $esc($validated['scheme']) . '</cbc:CustomizationID>'
            . '<cbc:ID>' . $esc($validated['invoice_number']) . '</cbc:ID>'
            . '<cbc:IssueDate>' . $esc($validated['issue_date']) . '</cbc:IssueDate>'
            . '<cbc:DocumentCurrencyCode>' . $esc($validated['currency']) . '</cbc:DocumentCurrencyCode>'
            . '<cac:AccountingSupplierParty><cac:Party>'
            . '<cac:PartyName><cbc:Name>' . $esc($validated['seller_name']) . '</cbc:Name></cac:PartyName>'
            . '<cac:PartyTaxScheme><cbc:CompanyID>' . $esc($validated['seller_tax_id']) . '</cbc:CompanyID></cac:PartyTaxScheme>'
            . '</cac:Party></cac:AccountingSupplierParty>'
            . '<cac:AccountingCustomerParty><cac:Party>'
            . '<cac:PartyName><cbc:Name>' . $esc($validated['buyer_name']) . '</cbc:Name></cac:PartyName>'
            . '<cac:PartyTaxScheme><cbc:CompanyID>' . $esc($validated['buyer_tax_id']) . '</cbc:CompanyID></cac:PartyTaxScheme>'
            . '</cac:Party></cac:AccountingCustomerParty>'
            . '<cac:TaxTotal><cbc:TaxAmount currencyID="' . $esc($validated['currency']) . '">' . $esc($taxFormatted) . '</cbc:TaxAmount></cac:TaxTotal>'
            . '<cac:LegalMonetaryTotal>'
            . '<cbc:TaxExclusiveAmount currencyID="' . $esc($validated['currency']) . '">' . $esc($subtotalFormatted) . '</cbc:TaxExclusiveAmount>'
            . '<cbc:TaxInclusiveAmount currencyID="' . $esc($validated['currency']) . '">' . $esc($totalFormatted) . '</cbc:TaxInclusiveAmount>'
            . '<cbc:PayableAmount currencyID="' . $esc($validated['currency']) . '">' . $esc($totalFormatted) . '</cbc:PayableAmount>'
            . '</cac:LegalMonetaryTotal>'
            . '</Invoice>';
    }

    /**
     * Encodes integer-tag TLV fields into ZATCA/Peppol Base64 QR representation.
     *
     * @param  array<int, string>  $fields
     */
    private function encodeQrTlvBase64(array $fields): string
    {
        $binary = '';
        foreach ($fields as $tag => $value) {
            $bytes = substr($value, 0, 255);
            $binary .= chr($tag) . chr(strlen($bytes)) . $bytes;
        }

        return base64_encode($binary);
    }

    private function formatCents(int $cents): string
    {
        $major = intdiv($cents, 100);
        $minor = abs($cents % 100);

        return $major . '.' . str_pad((string) $minor, 2, '0', STR_PAD_LEFT);
    }
}
