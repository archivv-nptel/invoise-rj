<?php

declare(strict_types=1);

namespace Tests\Unit\Core\R26;

use Core\R26\ChecksumChain;
use Core\R26\CircuitBreaker;
use Core\R26\ConfidenceCalibrator;
use Core\R26\DomainException;
use Core\R26\FeatureFlags;
use Core\R26\HybridDealExtractor;
use Core\R26\R26CrmDealToInvoiceAutoSyncSchema;
use Core\R26\R26CrmDealToInvoiceAutoSyncService;
use Core\R26\SourceSpanGrounder;
use Core\R26\TelemetryRingBuffer;
use Core\R26\TenantAuthorizer;
use PHPUnit\Framework\TestCase;

final class R26CrmSyncCoreTest extends TestCase
{
    private const SCHEMA_VERSION = 'internal.core.v1';

    public function testHybridDealExtractorHeuristicAndBcmathTotals(): void
    {
        $extractor = new HybridDealExtractor();
        $payload = [
            'schema_version' => self::SCHEMA_VERSION,
            'deal_id' => 'DL-UNIT-1001',
            'crm_provider' => 'salesforce',
            'deal_name' => 'Annual Enterprise Subscription',
            'deal_stage' => 'closed_won',
            'customer_name' => 'Acme Industrial Supply',
            'customer_email' => 'ap@acme.example.com',
            'currency' => 'USD',
            'discount_pct' => '10.00',
            'tax_rate_pct' => '8.25',
            'payment_terms_days' => 30,
            'source_text' => 'Deal DL-UNIT-1001 for Acme Industrial Supply. 3 Enterprise License @ 333.33 USD. Discount 10.00%. Tax 8.25%.',
            'line_items' => [
                [
                    'description' => 'Enterprise License',
                    'quantity' => '3',
                    'unit_price' => '333.33',
                ],
            ],
            'metadata' => null,
        ];

        $result = $extractor->extract($payload);

        $this->assertTrue($result['schema_compliant']);
        $this->assertSame('999.99', $result['totals']['subtotal']);
        $this->assertSame('100.00', $result['totals']['discount_amount']);
        $this->assertSame('899.99', $result['totals']['taxable_subtotal']);
        $this->assertSame('74.25', $result['totals']['tax_amount']);
        $this->assertSame('974.24', $result['totals']['total']);
        $this->assertGreaterThan(0.0, $result['grounding']['grounded_ratio']);
        $this->assertTrue($result['grounding']['all_verified']);
    }

    public function testHybridDealExtractorAcceptsR38RoutedModelOutput(): void
    {
        $extractor = new HybridDealExtractor();
        $payload = [
            'schema_version' => self::SCHEMA_VERSION,
            'deal_id' => 'DL-UNIT-R38-01',
            'crm_provider' => 'hubspot',
            'deal_name' => 'R38 Routed Deal',
            'deal_stage' => 'closed_won',
            'customer_name' => 'Meridian Cloud Corp',
            'customer_email' => 'billing@meridian.example.com',
            'currency' => 'EUR',
            'tax_rate_pct' => '20.00',
            'source_text' => 'Deal DL-UNIT-R38-01 Meridian Cloud Corp EUR 2 Platform Cluster @ 1000.00',
            'line_items' => [
                ['description' => 'Platform Cluster', 'quantity' => '2', 'unit_price' => '1000.00'],
            ],
        ];

        $r38Output = [
            'raw_confidence' => 0.96,
            'currency' => 'EUR',
            'line_items' => [
                ['description' => 'Platform Cluster', 'quantity' => '2', 'unit_price' => '1000.00'],
            ],
        ];

        $result = $extractor->extract($payload, $r38Output);
        $this->assertTrue($result['schema_compliant']);
        $this->assertSame('2000.00', $result['totals']['subtotal']);
        $this->assertSame('400.00', $result['totals']['tax_amount']);
        $this->assertSame('2400.00', $result['totals']['total']);
    }

    public function testHybridDealExtractorSchemaComplianceAcross25DiverseFixtures(): void
    {
        $extractor = new HybridDealExtractor();
        $schema = new R26CrmDealToInvoiceAutoSyncSchema();
        $compliant = 0;

        for ($i = 1; $i <= 25; $i++) {
            $dealId = sprintf('DL-DIV-%03d', $i);
            $payload = [
                'schema_version' => self::SCHEMA_VERSION,
                'deal_id' => $dealId,
                'crm_provider' => $i % 2 === 0 ? 'hubspot' : 'salesforce',
                'deal_name' => sprintf('Diverse Deal %03d', $i),
                'deal_stage' => 'closed_won',
                'customer_name' => sprintf('Client %03d LLC', $i),
                'customer_email' => sprintf('ap%03d@client.example.com', $i),
                'currency' => 'USD',
                'tax_rate_pct' => '5.00',
                'source_text' => sprintf('Deal %s for Client %03d LLC USD 1 Plan @ 200.00', $dealId, $i),
                'line_items' => [
                    ['description' => 'Plan', 'quantity' => '1', 'unit_price' => '200.00'],
                ],
                'metadata' => null,
            ];

            $validated = $schema->validateExecutePayload($payload);
            $this->assertTrue($validated['valid']);

            $extracted = $extractor->extract($validated['normalized']);
            if (($extracted['schema_compliant'] ?? false) === true) {
                $compliant++;
            }
        }

        $this->assertGreaterThan(0.95, $compliant / 25.0);
    }

    public function testSourceSpanGrounderOffsetVerificationAndTamperRejection(): void
    {
        $grounder = new SourceSpanGrounder();
        $sourceText = 'CRM Deal DL-SPAN-42 for Orbit Labs USD 500.00';

        $grounding = $grounder->ground($sourceText, [
            'deal_id' => 'DL-SPAN-42',
            'currency' => 'USD',
        ]);

        $this->assertTrue($grounding['all_verified']);
        $this->assertSame(1.0, $grounding['grounded_ratio']);
        $this->assertNotEmpty($grounding['spans']);

        foreach ($grounding['spans'] as $span) {
            $this->assertTrue($grounder->verifySpan($sourceText, $span));
        }

        $tampered = $grounding['spans'][0];
        $tampered['excerpt'] = 'TAMPERED-VALUE';
        $this->assertFalse($grounder->verifySpan($sourceText, $tampered));
    }

    public function testConfidenceCalibratorBands(): void
    {
        $calibrator = new ConfidenceCalibrator();

        $high = $calibrator->calibrate(0.95, 1.0, true, false);
        $this->assertSame('HIGH', $high['calibration_band']);
        $this->assertGreaterThanOrEqual(0.85, $high['calibrated_confidence']);

        $medium = $calibrator->calibrate(0.75, 0.70, true, false);
        $this->assertContains($medium['calibration_band'], ['MEDIUM', 'HIGH']);

        $low = $calibrator->calibrate(0.30, 0.0, false, true);
        $this->assertContains($low['calibration_band'], ['LOW', 'MEDIUM']);
        $this->assertLessThan(0.65, $low['calibrated_confidence']);
    }

    public function testChecksumChainDeterministicAndTamperEvident(): void
    {
        $chain = new ChecksumChain();
        $p1 = ['step' => 1, 'deal_id' => 'DL-CHAIN-1'];
        $p2 = ['step' => 2, 'deal_id' => 'DL-CHAIN-1', 'approved' => true];

        $c1 = $chain->compute(ChecksumChain::GENESIS_CHECKSUM, 'tenant-a', 'idem-1', 'SYNCED', $p1);
        $c1Repeat = $chain->compute(ChecksumChain::GENESIS_CHECKSUM, 'tenant-a', 'idem-1', 'SYNCED', $p1);
        $this->assertSame($c1, $c1Repeat);

        $c2 = $chain->compute($c1, 'tenant-a', 'idem-1', 'APPROVED', $p2);
        $this->assertNotSame($c1, $c2);

        $checkpoints = [
            ['previous_checksum' => ChecksumChain::GENESIS_CHECKSUM, 'status' => 'SYNCED', 'payload' => $p1, 'checksum' => $c1],
            ['previous_checksum' => $c1, 'status' => 'APPROVED', 'payload' => $p2, 'checksum' => $c2],
        ];
        $this->assertTrue($chain->verifyChain($checkpoints, 'tenant-a', 'idem-1'));

        $checkpoints[1]['payload']['approved'] = false;
        $this->assertFalse($chain->verifyChain($checkpoints, 'tenant-a', 'idem-1'));
    }

    public function testCircuitBreakerLifecycle(): void
    {
        $now = 1000.0;
        $clock = static function () use (&$now): float {
            return $now;
        };

        $cb = new CircuitBreaker(
            failureThreshold: 3,
            openTimeoutSeconds: 30.0,
            healthProbeIntervalSeconds: 15.0,
            clock: $clock
        );

        $this->assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());
        $this->assertTrue($cb->canAttempt());

        $cb->recordFailure();
        $cb->recordFailure();
        $cb->recordFailure();

        $this->assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());
        $this->assertFalse($cb->canAttempt());

        $now += 31.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
        $this->assertTrue($cb->canAttempt());

        $cb->recordSuccess();
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());
        $this->assertSame(0, $cb->getFailureCount());
    }

    public function testTelemetryRingBufferRecordsSpansAndTracksDroppedCount(): void
    {
        $buffer = new TelemetryRingBuffer(capacity: 3);
        for ($i = 1; $i <= 5; $i++) {
            $buffer->recordSpan("span.{$i}", "corr-{$i}", 'tenant-a', 1.25 * $i, 'OK', ['seq' => $i]);
        }

        $this->assertSame(3, $buffer->capacity());
        $this->assertSame(3, $buffer->count());
        $this->assertSame(2, $buffer->droppedCount());
        $snapshot = $buffer->snapshot();
        $this->assertCount(3, $snapshot);
        $this->assertSame('span.3', $snapshot[0]['name']);
        $this->assertSame('span.5', $snapshot[2]['name']);
    }

    public function testTenantAuthorizerEnforcesTenantIsolationRolesAndZedToken(): void
    {
        $auth = new TenantAuthorizer();
        $ok = $auth->authorize('execute', 'tenant-a', 'crm_sync_operator', 'tenant-a', 'zed_v1_valid001');
        $this->assertTrue($ok['authorized']);
        $this->assertTrue($ok['zed_token_verified']);

        try {
            $auth->authorize('read', 'tenant-attacker', 'admin', 'tenant-victim');
            $this->fail('Expected cross-tenant denial.');
        } catch (DomainException $e) {
            $this->assertSame('CROSS_TENANT_ACCESS_DENIED', $e->getErrorCode());
            $this->assertSame(403, $e->getHttpStatus());
        }

        try {
            $auth->authorize('execute', 'tenant-a', 'viewer');
            $this->fail('Expected viewer execute denial.');
        } catch (DomainException $e) {
            $this->assertSame('FORBIDDEN_ACTION', $e->getErrorCode());
            $this->assertSame(403, $e->getHttpStatus());
        }
    }

    public function testDomainExceptionCarriesErrorCodeAndHttpStatus(): void
    {
        $ex = new DomainException('Test failure', 'TEST_CODE', 409, ['k' => 'v'], true);
        $this->assertSame('TEST_CODE', $ex->getErrorCode());
        $this->assertSame(409, $ex->getHttpStatus());
        $this->assertTrue($ex->isRetryable());
        $envelope = $ex->toErrorEnvelope('corr-1');
        $this->assertSame('TEST_CODE', $envelope['error_code']);
        $this->assertSame('corr-1', $envelope['correlation_id']);
    }

    public function testSchemaRejectsInvalidSchemaVersion(): void
    {
        $schema = new R26CrmDealToInvoiceAutoSyncSchema();
        $validation = $schema->validateExecutePayload([
            'schema_version' => 'invalid.v99',
            'deal_id' => 'DL-BAD-1',
        ]);

        $this->assertFalse($validation['valid']);
        $this->assertNotEmpty($validation['errors']);
    }

    public function testServiceExecuteSyncDegradedFallbackTransitionSseAndWebhookSignature(): void
    {
        $flags = new FeatureFlags(['r20_f04_enabled' => true]);
        $service = new R26CrmDealToInvoiceAutoSyncService(featureFlags: $flags);

        $payload = [
            'schema_version' => self::SCHEMA_VERSION,
            'deal_id' => 'DL-SVC-100',
            'crm_provider' => 'salesforce',
            'deal_name' => 'Service Lifecycle Deal',
            'deal_stage' => 'closed_won',
            'customer_name' => 'Service Test Corp',
            'customer_email' => 'billing@servicetest.example.com',
            'currency' => 'USD',
            'tax_rate_pct' => '10.00',
            'source_text' => 'Deal DL-SVC-100 for Service Test Corp USD 2 Node @ 100.00',
            'line_items' => [['description' => 'Node', 'quantity' => '2', 'unit_price' => '100.00']],
        ];

        $degraded = $service->executeSync(
            'tenant-svc',
            'idem-svc-1',
            $payload,
            'corr-svc-1',
            static fn (): array => [
                'ok' => false,
                'degraded_fallback_used' => true,
                'provider_unavailable' => true,
                'error_envelope' => ['error_code' => 'OWN20_PROVIDER_UNAVAILABLE', 'code' => 'OWN20_PROVIDER_UNAVAILABLE'],
            ]
        );

        $this->assertTrue($degraded['degraded_fallback_used']);
        $this->assertSame('DEGRADED_FALLBACK', $degraded['status']);

        $transitioned = $service->computeTransition(
            'tenant-svc',
            'idem-svc-1',
            $degraded['status'],
            $degraded['audit_checksum'],
            $degraded,
            ['schema_version' => self::SCHEMA_VERSION, 'target_status' => 'APPROVED', 'expected_version' => 1, 'reason' => 'Approved'],
            'corr-svc-2'
        );
        $this->assertSame('APPROVED', $transitioned['status']);

        $frames = $service->buildSseFrames('exec-1', 'tenant-svc', 'corr-svc-2', $degraded, 'APPROVED', $transitioned['audit_checksum'], true);
        $this->assertCount(3, $frames);

        $secret = 'unit-webhook-secret';
        $rawBody = '{"deal_id":"DL-SVC-100"}';
        $sig = 'sha256=' . hash_hmac('sha256', $rawBody, $secret);
        $this->assertTrue($service->verifyWebhookSignature($rawBody, $sig, $secret));
        $this->assertFalse($service->verifyWebhookSignature($rawBody, 'sha256=' . str_repeat('0', 64), $secret));
    }
}
