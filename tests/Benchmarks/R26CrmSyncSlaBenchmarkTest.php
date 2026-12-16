<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\R26\HybridDealExtractor;
use Core\R26\R26CrmDealToInvoiceAutoSyncAdapter;
use Core\R26\R26CrmDealToInvoiceAutoSyncService;
use Core\R26\SourceSpanGrounder;
use PHPUnit\Framework\TestCase;

final class R26CrmSyncSlaBenchmarkTest extends TestCase
{
    private const SCHEMA_VERSION = 'internal.core.v1';

    public function testSla1P95StructuredInferenceUnder950MsAcross30Deals(): void
    {
        $adapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_STANDALONE_L1,
            endpoint: 'https://sidecar.r26.internal/v1/extract',
            allowedHosts: ['sidecar.r26.internal']
        );

        $service = new R26CrmDealToInvoiceAutoSyncService();
        $deals = $this->buildDeals(30);
        $latenciesMs = [];

        foreach ($deals as $index => $deal) {
            $corrId = sprintf('corr-sla1-%03d', $index + 1);
            $startNs = hrtime(true);
            $result = $service->executeSync(
                'tenant-benchmark',
                sprintf('bench-sla1-%03d', $index + 1),
                $deal,
                $corrId,
                static fn (array $ctx): array => $adapter->dispatch($ctx, $corrId)
            );
            $latenciesMs[] = (hrtime(true) - $startNs) / 1_000_000.0;

            $this->assertSame(self::SCHEMA_VERSION, $result['schema_version']);
        }

        $p95Ms = $this->percentile($latenciesMs, 95.0);
        $this->assertLessThan(
            950.0,
            $p95Ms,
            sprintf('SLA-1 breach: P95 structured inference latency %.2fms exceeded 950ms.', $p95Ms)
        );
    }

    public function testSla2DeterministicLocalFallbackUnder35MsP95Across25DegradedSyncs(): void
    {
        $tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r26_bench_' . bin2hex(random_bytes(6));
        mkdir($tempDir, 0700, true);
        $cert = $tempDir . DIRECTORY_SEPARATOR . 'c.crt';
        $key = $tempDir . DIRECTORY_SEPARATOR . 'c.key';
        $ca = $tempDir . DIRECTORY_SEPARATOR . 'ca.crt';
        file_put_contents($cert, 'CERT');
        file_put_contents($key, 'KEY');
        file_put_contents($ca, 'CA');

        try {
            $failingAdapter = new R26CrmDealToInvoiceAutoSyncAdapter(
                mode: R26CrmDealToInvoiceAutoSyncAdapter::MODE_MTLS_SIDECAR,
                endpoint: 'https://sidecar.r26.internal/v1/extract',
                allowedHosts: ['sidecar.r26.internal'],
                maxRetries: 0,
                mtls: [
                    'cert_path' => $cert,
                    'key_path' => $key,
                    'ca_path' => $ca,
                ],
                transport: static function (string $url, string $binaryPayload, array $options): array {
                    return ['status' => 503, 'body' => 'unavailable', 'headers' => []];
                },
                dnsResolver: static function (string $host): array {
                    return ['198.51.100.42'];
                }
            );

            $service = new R26CrmDealToInvoiceAutoSyncService();
            $deals = $this->buildDeals(25);
            $latenciesMs = [];

            foreach ($deals as $index => $deal) {
                $corrId = sprintf('corr-sla2-%03d', $index + 1);
                $startNs = hrtime(true);
                $result = $service->executeSync(
                    'tenant-benchmark',
                    sprintf('bench-sla2-%03d', $index + 1),
                    $deal,
                    $corrId,
                    static fn (array $ctx): array => $failingAdapter->dispatch($ctx, $corrId)
                );
                $latenciesMs[] = (hrtime(true) - $startNs) / 1_000_000.0;

                $this->assertTrue($result['degraded_fallback_used']);
                $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $result['provider_error']['error_code'] ?? null);
            }

            $p95Ms = $this->percentile($latenciesMs, 95.0);
            $this->assertLessThan(
                35.0,
                $p95Ms,
                sprintf('SLA-2 breach: P95 deterministic local fallback latency %.2fms exceeded 35ms.', $p95Ms)
            );
        } finally {
            @unlink($cert);
            @unlink($key);
            @unlink($ca);
            @rmdir($tempDir);
        }
    }

    public function testSla3Over95PercentSchemaComplianceAnd100PercentVerifiedSourceSpanGroundingAcross25Deals(): void
    {
        $extractor = new HybridDealExtractor();
        $grounder = new SourceSpanGrounder();

        $deals = $this->buildDeals(25);
        $schemaCompliantCount = 0;
        $verifiedGroundedCount = 0;

        foreach ($deals as $deal) {
            $extracted = $extractor->extract($deal);
            if (($extracted['schema_compliant'] ?? false) === true) {
                $schemaCompliantCount++;
            }

            $spans = $extracted['grounding']['spans'] ?? [];
            $allVerified = $spans !== [];
            foreach ($spans as $span) {
                if (!is_array($span) || !$grounder->verifySpan((string) $deal['source_text'], $span)) {
                    $allVerified = false;
                    break;
                }
            }

            if ($allVerified) {
                $verifiedGroundedCount++;
            }
        }

        $complianceRate = $schemaCompliantCount / count($deals);
        $groundingRate = (float) $verifiedGroundedCount / (float) count($deals);

        $this->assertGreaterThan(
            0.95,
            $complianceRate,
            sprintf('SLA-3 breach: schema compliance %.2f%% did not exceed 95%%.', $complianceRate * 100.0)
        );
        $this->assertSame(
            1.0,
            $groundingRate,
            sprintf('SLA-3 breach: source-span grounding %.2f%% must be 100%%.', $groundingRate * 100.0)
        );
    }

    /**
     * @param list<float> $samples
     */
    private function percentile(array $samples, float $percentile): float
    {
        sort($samples, SORT_NUMERIC);
        $count = count($samples);
        if ($count === 0) {
            return 0.0;
        }

        $rank = (int) ceil(($percentile / 100.0) * $count) - 1;
        $index = max(0, min($count - 1, $rank));

        return $samples[$index];
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function buildDeals(int $count): array
    {
        $crms = ['salesforce', 'hubspot', 'pipedrive', 'zoho', 'dynamics'];
        $currencies = ['USD', 'EUR', 'GBP', 'CAD', 'AUD'];
        $taxRates = ['0.00', '5.00', '7.50', '10.00', '18.00'];
        $terms = [15, 30, 45, 60, 30];

        $deals = [];
        for ($i = 1; $i <= $count; $i++) {
            $crm = $crms[($i - 1) % count($crms)];
            $currency = $currencies[($i - 1) % count($currencies)];
            $taxRate = $taxRates[($i - 1) % count($taxRates)];
            $termDays = $terms[($i - 1) % count($terms)];
            $dealId = sprintf('DL-BENCH-%03d', $i);
            $account = sprintf('Benchmark Client %02d Inc.', $i);
            $qty = (string) (($i % 6) + 1);
            $unitPrice = number_format(149.95 + ($i * 15.50), 2, '.', '');

            $sourceText = sprintf(
                'CRM (%s) Deal %s for %s (ap%02d@benchmark-client.example.com). Currency: %s. Line Item: Cloud Suite x %s @ %s. Tax: %s%%. Payment Terms: Net %d.',
                $crm,
                $dealId,
                $account,
                $i,
                $currency,
                $qty,
                $unitPrice,
                $taxRate,
                $termDays
            );

            $deals[] = [
                'schema_version' => self::SCHEMA_VERSION,
                'deal_id' => $dealId,
                'crm_provider' => $crm,
                'deal_name' => sprintf('Benchmark Deal %03d', $i),
                'deal_stage' => 'closed_won',
                'customer_name' => $account,
                'customer_email' => sprintf('ap%02d@benchmark-client.example.com', $i),
                'currency' => $currency,
                'tax_rate_pct' => $taxRate,
                'payment_terms_days' => $termDays,
                'source_text' => $sourceText,
                'line_items' => [
                    [
                        'description' => 'Cloud Suite',
                        'quantity' => $qty,
                        'unit_price' => $unitPrice,
                    ],
                ],
                'metadata' => null,
            ];
        }

        return $deals;
    }
}
