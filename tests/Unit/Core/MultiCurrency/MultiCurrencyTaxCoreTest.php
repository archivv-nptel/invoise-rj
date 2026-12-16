<?php

declare(strict_types=1);

namespace Tests\Unit\Core\MultiCurrency;

use Core\MultiCurrency\BcMathDecimal;
use Core\MultiCurrency\ChecksumChain;
use Core\MultiCurrency\CircuitBreaker;
use Core\MultiCurrency\DeterministicMemoCache;
use Core\MultiCurrency\DomainException;
use Core\MultiCurrency\FeatureFlags;
use Core\MultiCurrency\FxAndTaxEngine;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstAdapter;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstService;
use Core\MultiCurrency\TelemetryRingBuffer;
use Core\MultiCurrency\TenantAuthorizer;
use Core\MultiCurrency\ZeroCopyBatchPipeline;
use PHPUnit\Framework\TestCase;

final class MultiCurrencyTaxCoreTest extends TestCase
{
    public function testBcMathDecimalZeroFloatDriftAndCurrencyRounding(): void
    {
        $sum = BcMathDecimal::add('0.1', '0.2', 2);
        self::assertSame('0.30', $sum);

        $diff = BcMathDecimal::sub('1.00', '0.30', 2);
        self::assertSame('0.70', $diff);

        $product = BcMathDecimal::mul('19.99', '3', 2);
        self::assertSame('59.97', $product);

        $quotient = BcMathDecimal::div('100', '4', 2);
        self::assertSame('25.00', $quotient);

        // HALF_UP rounding for 2-decimal USD/EUR vs 0-decimal JPY
        self::assertSame('1.01', BcMathDecimal::roundHalfUp('1.005', 2));
        self::assertSame('1.00', BcMathDecimal::roundHalfUp('1.004', 2));
        self::assertSame('101', BcMathDecimal::roundHalfUp('100.5', 0));
        self::assertSame('100', BcMathDecimal::roundHalfUp('100.4', 0));
        self::assertSame(0, BcMathDecimal::minorUnitsForCurrency('JPY'));
        self::assertSame(2, BcMathDecimal::minorUnitsForCurrency('USD'));
        self::assertSame(2, BcMathDecimal::minorUnitsForCurrency('EUR'));
    }

    public function testFxAndTaxEngineCrossRatesAndAllTaxRegimes(): void
    {
        $engine = new FxAndTaxEngine();

        // Multi-currency cross-rate conversion EUR -> USD and USD -> JPY
        $eurToUsd = $engine->calculateLine(
            [
                'line_id' => 'line-eur-usd',
                'description' => 'SaaS Platform License',
                'quantity' => '2',
                'unit_price' => '100.00',
                'source_currency' => 'EUR',
            ],
            [
                'target_currency' => 'USD',
                'fx_rate_override' => '1.10',
                'tax_regime' => 'US_SALES',
                'state_code' => 'NY',
            ]
        );
        self::assertSame('220.00', $eurToUsd['net_target']);
        self::assertSame('17.60', $eurToUsd['tax_target']);
        self::assertSame('237.60', $eurToUsd['gross_target']);

        $usdToJpy = $engine->calculateLine(
            [
                'line_id' => 'line-usd-jpy',
                'description' => 'Tokyo Support Pack',
                'quantity' => '1',
                'unit_price' => '10.00',
                'source_currency' => 'USD',
            ],
            [
                'target_currency' => 'JPY',
                'fx_rate_override' => '150.55',
                'tax_regime' => 'EXEMPT',
            ]
        );
        self::assertSame('1506', $usdToJpy['net_target']);
        self::assertSame('0', $usdToJpy['tax_target']);
        self::assertSame('1506', $usdToJpy['gross_target']);

        // EU_VAT reverse-charge (category AE -> 0% tax)
        $euReverse = $engine->calculateLine(
            [
                'line_id' => 'line-eu-rc',
                'description' => 'EU B2B Consulting',
                'quantity' => '1',
                'unit_price' => '500.00',
                'source_currency' => 'EUR',
                'tax_category' => 'AE',
            ],
            [
                'target_currency' => 'EUR',
                'fx_rate_override' => '1.00',
                'tax_regime' => 'EU_VAT',
                'country_code' => 'DE',
                'reverse_charge' => true,
            ]
        );
        self::assertSame('0.00', $euReverse['tax_target']);
        self::assertSame('500.00', $euReverse['gross_target']);
        self::assertTrue($euReverse['reverse_charge_applied']);
        self::assertSame('AE', $euReverse['peppol_tax_category']);

        // IN_GST intra-state (CGST + SGST split) vs inter-state (IGST)
        $inIntra = $engine->calculateLine(
            [
                'line_id' => 'line-in-intra',
                'description' => 'Cloud Hosting India Intra',
                'quantity' => '1',
                'unit_price' => '1000.00',
                'source_currency' => 'INR',
            ],
            [
                'target_currency' => 'INR',
                'fx_rate_override' => '1.00',
                'tax_regime' => 'IN_GST',
                'country_code' => 'IN',
                'inter_state' => false,
            ]
        );
        self::assertSame('180.00', $inIntra['tax_target']);
        $intraCodes = array_column($inIntra['tax_breakdown'], 'amount', 'code');
        self::assertSame('90.00', $intraCodes['CGST'] ?? null);
        self::assertSame('90.00', $intraCodes['SGST'] ?? null);

        $inInter = $engine->calculateLine(
            [
                'line_id' => 'line-in-inter',
                'description' => 'Cloud Hosting India Inter',
                'quantity' => '1',
                'unit_price' => '1000.00',
                'source_currency' => 'INR',
            ],
            [
                'target_currency' => 'INR',
                'fx_rate_override' => '1.00',
                'tax_regime' => 'IN_GST',
                'country_code' => 'IN',
                'inter_state' => true,
            ]
        );
        self::assertSame('180.00', $inInter['tax_target']);
        $interCodes = array_column($inInter['tax_breakdown'], 'amount', 'code');
        self::assertSame('180.00', $interCodes['IGST'] ?? null);

        // UK_VAT, AU_GST, SG_GST, CA_GST_HST
        foreach ([
            ['UK_VAT', 'GBP', 'GB', '20.00'],
            ['AU_GST', 'AUD', 'AU', '10.00'],
            ['SG_GST', 'SGD', 'SG', '9.00'],
            ['CA_GST_HST', 'CAD', 'CA', '5.00'],
        ] as [$regime, $currency, $country, $expectedTax]) {
            $res = $engine->calculateLine(
                [
                    'line_id' => 'line-' . strtolower($regime),
                    'description' => $regime . ' item',
                    'quantity' => '1',
                    'unit_price' => '100.00',
                    'source_currency' => $currency,
                ],
                [
                    'target_currency' => $currency,
                    'fx_rate_override' => '1.00',
                    'tax_regime' => $regime,
                    'country_code' => $country,
                ]
            );
            self::assertSame($expectedTax, $res['tax_target'], "Failed tax check for {$regime}");
        }

        // R20-E002 Peppol SchemeId validation
        $engine->validatePeppolSchemeId('0088');
        $engine->validatePeppolSchemeId('0192');

        $this->expectException(DomainException::class);
        $engine->validatePeppolSchemeId('INVALID_SCHEME_9999');
    }

    public function testDeterministicMemoCacheHitRateAndLruEviction(): void
    {
        $cache = new DeterministicMemoCache(2);
        self::assertSame(64, strlen(DeterministicMemoCache::hashKey('sample-key')));

        self::assertNull($cache->get('k1'));
        $cache->put('k1', ['total' => '100.00']);
        self::assertTrue($cache->has('k1'));
        self::assertSame(['total' => '100.00'], $cache->get('k1'));

        $cache->put('k2', ['total' => '200.00']);
        // Touch k1 so k2 becomes least-recently-used
        self::assertSame(['total' => '100.00'], $cache->get('k1'));
        // Inserting k3 evicts k2
        $cache->put('k3', ['total' => '300.00']);
        self::assertTrue($cache->has('k1'));
        self::assertFalse($cache->has('k2'));
        self::assertTrue($cache->has('k3'));

        $cache->clear();
        $cache->put('hot-key', ['checksum' => 'abc']);
        for ($i = 0; $i < 999; $i++) {
            self::assertSame(['checksum' => 'abc'], $cache->get('hot-key'));
        }
        // 1 miss + 999 hits -> 99.9% >= 99.5%
        self::assertNull($cache->get('cold-key'));
        $stats = $cache->stats();
        self::assertSame(999, $stats['hits']);
        self::assertSame(1, $stats['misses']);
        self::assertGreaterThanOrEqual(0.995, $stats['hit_rate']);

        $this->expectException(DomainException::class);
        new DeterministicMemoCache(0);
    }

    public function testZeroCopyBatchPipelineStreamingAndBackpressure(): void
    {
        $pipeline = new ZeroCopyBatchPipeline();
        $source = static function (): \Generator {
            for ($i = 1; $i <= 125; $i++) {
                yield ['line_id' => $i, 'amount' => '10.00'];
            }
        };

        $batchCount = 0;
        $totalItems = 0;
        foreach ($pipeline->streamWindows($source(), 50) as $window) {
            $batchCount++;
            $totalItems += count($window['items']);
        }

        self::assertSame(125, $totalItems);
        self::assertGreaterThanOrEqual(3, $batchCount);
    }

    public function testChecksumChainGenesisAndTamperDetection(): void
    {
        $chain = new ChecksumChain();
        $first = $chain->compute(
            ChecksumChain::GENESIS_CHECKSUM,
            'tenant-alpha',
            'idem-chain-1',
            'CHECKPOINTED',
            ['total' => '118.00']
        );
        $second = $chain->compute(
            $first,
            'tenant-alpha',
            'idem-chain-1',
            'SETTLED',
            ['total' => '118.00']
        );

        self::assertSame(64, strlen($first));
        self::assertSame(64, strlen($second));
        self::assertNotSame($first, $second);

        self::assertTrue($chain->verifyStep($first, ChecksumChain::GENESIS_CHECKSUM, 'tenant-alpha', 'idem-chain-1', 'CHECKPOINTED', ['total' => '118.00']));
        self::assertTrue($chain->verifyStep($second, $first, 'tenant-alpha', 'idem-chain-1', 'SETTLED', ['total' => '118.00']));

        // Full chain verification & tamper detection
        self::assertTrue($chain->verifyChain([
            [
                'previous_checksum' => ChecksumChain::GENESIS_CHECKSUM,
                'checksum' => $first,
                'status' => 'CHECKPOINTED',
                'payload' => ['total' => '118.00'],
            ],
            [
                'previous_checksum' => $first,
                'checksum' => $second,
                'status' => 'SETTLED',
                'payload' => ['total' => '118.00'],
            ],
        ], 'tenant-alpha', 'idem-chain-1'));

        self::assertFalse($chain->verifyStep($second, $first, 'tenant-alpha', 'idem-chain-1', 'SETTLED', ['total' => '999.00']));
        self::assertFalse($chain->verifyStep($second, str_repeat('a', 64), 'tenant-alpha', 'idem-chain-1', 'SETTLED', ['total' => '118.00']));
    }

    public function testTelemetryRingBufferBoundAndDropCounter(): void
    {
        $buffer = new TelemetryRingBuffer(1000);
        for ($i = 0; $i < 1050; $i++) {
            $buffer->recordSpan('fx_tax_eval', 'corr-' . $i, 'tenant-alpha', 1.25, 'OK', ['seq' => $i]);
        }

        $events = $buffer->snapshot();
        self::assertCount(1000, $events);
        self::assertSame(50, $buffer->droppedCount());
    }

    public function testFeatureFlagsDefaultsAndOverrides(): void
    {
        $flags = new FeatureFlags([
            'r20_f02_enabled' => true,
            'r20_f02_grpc_bidi_stream' => false,
        ]);

        self::assertTrue($flags->isEnabled('r20_f02_enabled'));
        self::assertFalse($flags->isEnabled('r20_f02_grpc_bidi_stream'));
        self::assertFalse($flags->isEnabled('nonexistent_flag'));
        self::assertNotEmpty($flags->all());
    }

    public function testCircuitBreakerStateTransitionsAndMetrics(): void
    {
        $now = 500.0;
        $clock = static function () use (&$now): float {
            return $now;
        };

        $cb = new CircuitBreaker(5, 30.0, 15.0, $clock);
        self::assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());
        self::assertTrue($cb->canAttempt());
        self::assertFalse($cb->shouldRunHealthProbe());

        for ($i = 0; $i < 5; $i++) {
            $cb->recordFailure();
        }
        self::assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());
        self::assertFalse($cb->canAttempt());
        self::assertFalse($cb->shouldRunHealthProbe());

        $now += 15.0;
        self::assertTrue($cb->shouldRunHealthProbe());
        $cb->markHealthProbeAttempted();
        self::assertFalse($cb->shouldRunHealthProbe());

        $now += 15.0;
        self::assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
        self::assertTrue($cb->canAttempt());

        // Failure in HALF_OPEN re-opens circuit
        $cb->recordFailure();
        self::assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());

        // Advance 30s -> HALF_OPEN -> success -> CLOSED
        $now += 30.0;
        self::assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
        $cb->recordSuccess();
        self::assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());

        $metrics = $cb->getMetrics();
        self::assertSame(1, $metrics['health_probe_count']);
        self::assertSame(1, $metrics['total_successes']);
        self::assertSame(6, $metrics['total_failures']);

        $cb->reset();
        self::assertSame(0, $cb->getFailureCount());

        $this->expectException(DomainException::class);
        new CircuitBreaker(0);
    }

    public function testTenantAuthorizerFailClosedRbacZedTokenAndZeroCrossTenantLeak(): void
    {
        $authorizer = new TenantAuthorizer();

        $decision = $authorizer->authorize('execute', 'tenant-alpha', ['billing_operator'], 'tenant-alpha', 'zed_token_valid_123456');
        self::assertTrue($decision['authorized']);

        $readDecision = $authorizer->authorize('read', 'tenant-alpha', ['billing_reader'], 'tenant-alpha');
        self::assertTrue($readDecision['authorized']);

        $adminDecision = $authorizer->authorize('admin', 'tenant-alpha', ['billing_admin'], 'tenant-alpha');
        self::assertTrue($adminDecision['authorized']);

        // Cross-tenant access must fail closed with zero victim tenant leak
        try {
            $authorizer->authorize('read', 'tenant-attacker', ['tenant_admin'], 'tenant-victim-secret-999');
            self::fail('Expected CROSS_TENANT_FORBIDDEN.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->getHttpStatus());
            $envelope = $e->toErrorEnvelope('corr-sec-1');
            $serialized = json_encode($envelope) ?: '';
            self::assertStringNotContainsString('tenant-victim-secret-999', $serialized);
        }

        // Empty tenant rejected
        try {
            $authorizer->authorize('read', '', ['billing_operator'], 'tenant-alpha');
            self::fail('Expected empty tenant rejection.');
        } catch (DomainException $e) {
            self::assertSame(401, $e->getHttpStatus());
        }

        // Malformed ZedToken rejected
        try {
            $authorizer->authorize('read', 'tenant-alpha', ['billing_operator'], 'tenant-alpha', 'bad token!@#');
            self::fail('Expected malformed ZedToken rejection.');
        } catch (DomainException $e) {
            self::assertSame(422, $e->getHttpStatus());
        }

        // Reader blocked on execute
        try {
            $authorizer->authorize('execute', 'tenant-alpha', ['billing_reader'], 'tenant-alpha');
            self::fail('Expected RBAC forbidden.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->getHttpStatus());
        }
    }

    public function testDomainExceptionToErrorEnvelope(): void
    {
        $exception = new DomainException(
            'Rate limit exceeded',
            'RATE_LIMITED',
            429,
            ['retry_after' => 5],
            true
        );

        self::assertSame('RATE_LIMITED', $exception->getErrorCode());
        self::assertSame(429, $exception->getHttpStatus());
        self::assertSame(['retry_after' => 5], $exception->getDetails());
        self::assertTrue($exception->isRetryable());

        $envelope = $exception->toErrorEnvelope('corr-env-42');
        self::assertSame([
            'code' => 'RATE_LIMITED',
            'message' => 'Rate limit exceeded',
            'http_status' => 429,
            'retryable' => true,
            'details' => ['retry_after' => 5],
            'correlation_id' => 'corr-env-42',
        ], $envelope);
    }

    public function testSchemaValidationExecuteTransitionMetadataNullAndJsonSchema(): void
    {
        $schema = new MultiCurrencyAutomatedTaxGstSchema();
        $jsonSchema = $schema->loadJsonSchema();
        self::assertIsArray($jsonSchema);
        self::assertNotEmpty($jsonSchema);

        $validExecute = [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'source_currency' => 'USD',
            'target_currency' => 'INR',
            'fx_rate_override' => '84.25',
            'tax_regime' => 'IN_GST',
            'country_code' => 'IN',
            'peppol_scheme_id' => '0088',
            'metadata' => null,
            'line_items' => [
                [
                    'line_id' => 'line-1',
                    'description' => 'Enterprise Plan',
                    'quantity' => '1',
                    'unit_price' => '100.00',
                    'source_currency' => 'USD',
                    'tax_category' => 'S',
                ],
            ],
        ];
        $validated = $schema->validateExecutePayload($validExecute);
        self::assertTrue($validated['valid']);
        self::assertSame([], $validated['normalized']['metadata']);

        $validTransition = [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'target_status' => 'SETTLED',
            'reason' => 'Invoice settled',
            'metadata' => null,
        ];
        $validatedTransition = $schema->validateTransitionPayload($validTransition);
        self::assertTrue($validatedTransition['valid']);
        self::assertSame('SETTLED', $validatedTransition['normalized']['target_status']);

        // Invalid schema version rejected
        $invalidPayload = $validExecute;
        $invalidPayload['schema_version'] = '99.99.99';
        $invalidResult = $schema->validateExecutePayload($invalidPayload);
        self::assertFalse($invalidResult['valid']);
        self::assertNotEmpty($invalidResult['errors']);
    }

    public function testServiceExecuteTransitionSseFramesAndDegradedFallback(): void
    {
        $service = new MultiCurrencyAutomatedTaxGstService();

        $payload = [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'source_currency' => 'USD',
            'target_currency' => 'EUR',
            'fx_rate_override' => '0.92',
            'tax_regime' => 'EU_VAT',
            'country_code' => 'FR',
            'peppol_scheme_id' => '0088',
            'metadata' => null,
            'line_items' => [
                [
                    'line_id' => 'line-1',
                    'description' => 'Annual Subscription',
                    'quantity' => '1',
                    'unit_price' => '100.00',
                    'source_currency' => 'USD',
                    'tax_category' => 'S',
                ],
            ],
        ];

        $executed = $service->executePipeline('tenant-alpha', 'idem-svc-001', $payload, 'corr-svc-1');
        self::assertSame('92.00', $executed['payload']['totals']['net_target']);
        self::assertSame('18.40', $executed['payload']['totals']['tax_target']);
        self::assertSame('110.40', $executed['payload']['totals']['gross_target']);
        self::assertSame(64, strlen($executed['audit_checksum']));

        $transitioned = $service->computeTransition(
            'tenant-alpha',
            'idem-svc-001',
            $executed['status'],
            $executed['audit_checksum'],
            $executed['payload'],
            [
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'target_status' => 'SETTLED',
                'reason' => 'Payment confirmed',
            ],
            'corr-svc-2'
        );
        self::assertSame('SETTLED', $transitioned['status']);
        self::assertNotSame($executed['audit_checksum'], $transitioned['audit_checksum']);

        $frames = $service->buildSseFrames(
            'exec-svc-1',
            'tenant-alpha',
            'corr-svc-3',
            $transitioned['payload'],
            $transitioned['status'],
            $transitioned['audit_checksum'],
            false
        );
        self::assertNotEmpty($frames);
        $rawFrames = implode("\n", array_column($frames, 'raw'));
        self::assertStringContainsString('com.meridian.r20.multi_currency_automated_tax_gst.v1', $rawFrames);

        // Degraded fallback via sidecar adapter
        $degradedAdapter = new MultiCurrencyAutomatedTaxGstAdapter([
            'mode' => MultiCurrencyAutomatedTaxGstAdapter::MODE_DEGRADED,
        ]);
        $degradedResult = $service->executePipeline(
            'tenant-alpha',
            'idem-svc-deg',
            $payload,
            'corr-svc-deg',
            static fn (array $ctx): array => $degradedAdapter->dispatch($ctx, 'corr-svc-deg')
        );
        self::assertTrue($degradedResult['degraded_fallback_used']);
        self::assertSame('DEGRADED_FALLBACK', $degradedResult['status']);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $degradedResult['error_envelope']['code']);
    }

    public function testBcMathDecimalEdgeCasesAndValidationErrors(): void
    {
        self::assertSame('-1.01', BcMathDecimal::roundHalfUp('-1.005', 2));
        self::assertSame('-1.00', BcMathDecimal::roundHalfUp('-1.004', 2));
        self::assertSame(0, BcMathDecimal::compare('10.00', '10.0000', 4));
        self::assertSame(1, BcMathDecimal::compare('10.01', '10.00', 2));
        self::assertSame(-1, BcMathDecimal::compare('9.99', '10.00', 2));
        self::assertSame('123.4500', BcMathDecimal::normalize(' 123.45 ', 4));
        self::assertSame('0.00', BcMathDecimal::normalize(0, 2));
        self::assertSame('12.50', BcMathDecimal::normalize(12.5, 2));

        // Division by zero throws DomainException
        try {
            BcMathDecimal::div('10', '0', 2);
            self::fail('Expected division by zero DomainException.');
        } catch (DomainException $e) {
            self::assertSame('DIVISION_BY_ZERO', $e->getErrorCode());
        }

        // Invalid decimal string throws DomainException
        try {
            BcMathDecimal::normalize('not-a-number', 2);
            self::fail('Expected invalid decimal DomainException.');
        } catch (DomainException $e) {
            self::assertSame('INVALID_DECIMAL', $e->getErrorCode());
        }
    }

    public function testFxAndTaxEngineUnsupportedCurrenciesAndNegativeOverrideErrors(): void
    {
        $engine = new FxAndTaxEngine();

        // Cross-rate lookup without override
        $crossRate = $engine->resolveFxRate('EUR', 'INR');
        self::assertTrue(BcMathDecimal::compare($crossRate, '0', 8) > 0);
        self::assertSame('1.00000000', $engine->resolveFxRate('USD', 'USD'));

        // Ontario HST 13% & US CA/OR sales tax
        $onHst = $engine->calculateLine(
            ['line_id' => 'on-1', 'description' => 'Ontario', 'quantity' => '1', 'unit_price' => '100.00', 'source_currency' => 'CAD'],
            ['target_currency' => 'CAD', 'tax_regime' => 'CA_GST_HST', 'country_code' => 'CA', 'state_code' => 'ON']
        );
        self::assertSame('13.00', $onHst['tax_target']);

        $orTax = $engine->calculateLine(
            ['line_id' => 'or-1', 'description' => 'Oregon', 'quantity' => '1', 'unit_price' => '100.00', 'source_currency' => 'USD'],
            ['target_currency' => 'USD', 'tax_regime' => 'US_SALES', 'country_code' => 'US', 'state_code' => 'OR']
        );
        self::assertSame('0.00', $orTax['tax_target']);

        try {
            $engine->resolveFxRate('ZZZ', 'USD');
            self::fail('Expected unsupported source currency.');
        } catch (DomainException $e) {
            self::assertSame('UNSUPPORTED_CURRENCY', $e->getErrorCode());
        }

        try {
            $engine->resolveFxRate('USD', 'ZZZ');
            self::fail('Expected unsupported target currency.');
        } catch (DomainException $e) {
            self::assertSame('UNSUPPORTED_CURRENCY', $e->getErrorCode());
        }

        try {
            $engine->resolveFxRate('USD', 'EUR', '-1.5');
            self::fail('Expected invalid FX rate override.');
        } catch (DomainException $e) {
            self::assertSame('INVALID_FX_RATE_OVERRIDE', $e->getErrorCode());
        }
    }

    public function testSchemaValidationErrorBranchesAndTelemetryBufferMethods(): void
    {
        $schema = new MultiCurrencyAutomatedTaxGstSchema();

        $badExecute = $schema->validateExecutePayload([
            'schema_version' => 'wrong.v0',
            'target_currency' => 'ZZZ',
            'source_currency' => 'YYY',
            'tax_regime' => 'UNKNOWN_REGIME',
            'country_code' => 'INVALID',
            'fx_rate_override' => '-5',
            'batch_window_size' => 99999,
            'peppol_scheme_id' => 'BAD_SCHEME',
            'line_items' => [],
            'metadata' => 'not-an-array',
        ]);
        self::assertFalse($badExecute['valid']);
        self::assertGreaterThanOrEqual(5, count($badExecute['errors']));

        $badLine = $schema->validateExecutePayload([
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'target_currency' => 'USD',
            'line_items' => [
                [
                    'description' => '',
                    'quantity' => '-1',
                    'unit_price' => 'abc',
                    'tax_category' => 'INVALID',
                ],
            ],
        ]);
        self::assertFalse($badLine['valid']);

        $badTransition = $schema->validateTransitionPayload([
            'schema_version' => 'wrong.v0',
            'target_status' => 'NONEXISTENT_STATUS',
            'reason' => str_repeat('x', 505),
            'metadata' => 'bad',
        ]);
        self::assertFalse($badTransition['valid']);
        self::assertGreaterThanOrEqual(3, count($badTransition['errors']));

        $missingTransition = $schema->validateTransitionPayload([]);
        self::assertFalse($missingTransition['valid']);

        // TelemetryRingBuffer additional methods
        $buffer = new TelemetryRingBuffer(10);
        self::assertSame(10, $buffer->capacity());
        self::assertSame(0, $buffer->count());
        $buffer->recordSpan('span.a', 'corr-1', 'tenant-a', 2.5, 'OK', ['k' => 'v']);
        self::assertSame(1, $buffer->count());
        $buffer->clear();
        self::assertSame(0, $buffer->count());

        $this->expectException(DomainException::class);
        new TelemetryRingBuffer(0);
    }

    public function testServiceFeatureFlagsDisabledAndEmptyCheckpointSseFallback(): void
    {
        $disabledService = new MultiCurrencyAutomatedTaxGstService(
            featureFlags: new FeatureFlags(['r20_f02_enabled' => false])
        );
        try {
            $disabledService->executePipeline('tenant-a', 'idem-dis', ['target_currency' => 'USD'], 'corr-dis');
            self::fail('Expected FEATURE_DISABLED.');
        } catch (DomainException $e) {
            self::assertSame('FEATURE_DISABLED', $e->getErrorCode());
            self::assertSame(503, $e->getHttpStatus());
        }

        $noFallbackService = new MultiCurrencyAutomatedTaxGstService(
            featureFlags: new FeatureFlags(['r20_f02_offline_fallback' => false])
        );
        $validPayload = [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'source_currency' => 'USD',
            'target_currency' => 'EUR',
            'tax_regime' => 'EU_VAT',
            'country_code' => 'FR',
            'line_items' => [
                ['line_id' => 'l1', 'description' => 'Item', 'quantity' => '1', 'unit_price' => '10.00', 'source_currency' => 'USD'],
            ],
        ];
        try {
            $noFallbackService->executePipeline(
                'tenant-a',
                'idem-nofb',
                $validPayload,
                'corr-nofb',
                static fn (array $ctx): array => ['ok' => false, 'degraded_fallback_used' => true, 'error' => 'down']
            );
            self::fail('Expected OWN20_PROVIDER_UNAVAILABLE when offline fallback disabled.');
        } catch (DomainException $e) {
            self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $e->getErrorCode());
            self::assertSame(503, $e->getHttpStatus());
        }

        $noSseService = new MultiCurrencyAutomatedTaxGstService(
            featureFlags: new FeatureFlags(['r20_f02_sse_streaming' => false])
        );
        try {
            $noSseService->buildSseFrames('exec-1', 'tenant-a', 'corr-1', [], 'COMPLETED', str_repeat('a', 64));
            self::fail('Expected SSE_STREAMING_DISABLED.');
        } catch (DomainException $e) {
            self::assertSame('SSE_STREAMING_DISABLED', $e->getErrorCode());
            self::assertSame(503, $e->getHttpStatus());
        }

        // Empty checkpoints fallback frame + getters
        $service = new MultiCurrencyAutomatedTaxGstService();
        $fallbackFrames = $service->buildSseFrames('exec-empty', 'tenant-a', 'corr-empty', ['totals' => []], 'COMPLETED', str_repeat('b', 64));
        self::assertCount(1, $fallbackFrames);
        self::assertInstanceOf(TelemetryRingBuffer::class, $service->getTelemetryBuffer());
        self::assertInstanceOf(DeterministicMemoCache::class, $service->getCache());
        self::assertInstanceOf(FeatureFlags::class, $service->getFeatureFlags());
        self::assertInstanceOf(MultiCurrencyAutomatedTaxGstSchema::class, $service->getSchema());
    }
}
