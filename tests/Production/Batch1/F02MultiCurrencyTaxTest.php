<?php

declare(strict_types=1);

namespace Tests\Production\Batch1;

use App\Production\Batch1\Controllers\F02MultiCurrencyTaxController;
use App\Production\Batch1\Repositories\F02MultiCurrencyTaxRepository;
use App\Production\Batch1\Services\F02MultiCurrencyTaxService;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F02MultiCurrencyTaxTest extends TestCase
{
    private const SIGNING_SECRET = 'meridian-r20-f02-test-signing-secret-32b';

    private const TOKEN_TENANT_A_WRITE = 'tok_f02_tenant_a_write_secret';

    private const TOKEN_TENANT_A_READ = 'tok_f02_tenant_a_read_secret';

    private const TOKEN_TENANT_A_VIEWER = 'tok_f02_tenant_a_viewer_secret';

    private const TOKEN_TENANT_B_WRITE = 'tok_f02_tenant_b_write_secret';

    private F02MultiCurrencyTaxRepository $repository;

    private TenantResilienceGuard $resilienceGuard;

    private F02MultiCurrencyTaxService $service;

    private F02MultiCurrencyTaxController $controller;

    protected function setUp(): void
    {
        parent::setUp();

        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);

        $capsule = new Capsule();
        $capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $capsule->setAsGlobal();
        $capsule->bootEloquent();

        $schema = $capsule->schema();

        $schema->create('invoise_api_keys', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('actor_id');
            $table->string('key_name');
            $table->string('token_hash')->unique();
            $table->text('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $schema->create('invoise_rj_core_f02_state_f02', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('actor_id');
            $table->string('idempotency_key');
            $table->string('status');
            $table->integer('version')->default(1);
            $table->text('payload_json');
            $table->text('result_json');
            $table->string('audit_checksum');
            $table->string('event_type');
            $table->boolean('degraded_fallback_used')->default(false);
            $table->integer('latency_ms')->default(0);
            $table->timestamp('deleted_at')->nullable();
            $table->timestamp('created_at')->nullable();
            $table->timestamp('updated_at')->nullable();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $schema->create('invoise_rj_usage_quota_ledger', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('feature_id')->index();
            $table->string('record_id');
            $table->integer('units_consumed');
            $table->string('audit_checksum');
            $table->timestamp('recorded_at');
        });

        $this->seedApiKey('key_a_write', 'tenant_a', 'actor_a_1', self::TOKEN_TENANT_A_WRITE, ['billing:write']);
        $this->seedApiKey('key_a_read', 'tenant_a', 'actor_a_2', self::TOKEN_TENANT_A_READ, ['billing:read']);
        $this->seedApiKey('key_a_viewer', 'tenant_a', 'actor_a_3', self::TOKEN_TENANT_A_VIEWER, ['support:viewer']);
        $this->seedApiKey('key_b_write', 'tenant_b', 'actor_b_1', self::TOKEN_TENANT_B_WRITE, ['billing:write']);

        $this->repository = new F02MultiCurrencyTaxRepository();
        $this->resilienceGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 120,
        );
        $this->service = new F02MultiCurrencyTaxService($this->repository, $this->resilienceGuard);
        $this->controller = new F02MultiCurrencyTaxController(new InvoiseAuthGuard(), $this->service);
    }

    public function testPositiveCreateAndIdempotentReplay(): void
    {
        $payload = [
            'source_currency' => 'USD',
            'target_currency' => 'EUR',
            'destination_country' => 'DE',
            'latency_ms' => 999999,
            'line_items' => [
                ['description' => 'Enterprise License', 'unit_amount' => 100.00, 'quantity' => 2],
            ],
        ];

        $createResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            $payload,
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-f02-create-001',
            ],
        ));

        self::assertSame(201, $createResponse->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createResponse->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = $createResponse->getData(true);
        self::assertFalse($body['replayed']);
        self::assertSame(1, $body['quota_units_consumed']);

        /** @var array<string, mixed> $record */
        $record = $body['data'];
        self::assertSame('tenant_a', $record['tenant_id']);
        self::assertSame(1, $record['version']);
        self::assertSame(F02MultiCurrencyTaxService::EVENT_TYPE, $record['event_type']);
        self::assertLessThan(60000, $record['latency_ms']);
        self::assertNotSame(999999, $record['latency_ms']);

        /** @var array<string, mixed> $result */
        $result = $record['result'];
        /** @var array<string, mixed> $cloudEvent */
        $cloudEvent = $result['cloud_event'];
        self::assertSame('1.0', $cloudEvent['specversion']);
        self::assertSame(F02MultiCurrencyTaxService::EVENT_TYPE, $cloudEvent['type']);
        self::assertSame('tenant_a', $cloudEvent['tenantid']);
        self::assertSame(64, strlen((string) $cloudEvent['signature_sha256']));

        // Verify deterministic HMAC-SHA256 audit checksum
        $calculationWithoutEvent = $result;
        unset($calculationWithoutEvent['cloud_event']);
        $expectedChecksum = InvoiseCrypto::canonicalPayloadChecksum([
            'feature_id' => F02MultiCurrencyTaxService::FEATURE_ID,
            'record_id' => $record['id'],
            'tenant_id' => 'tenant_a',
            'version' => 1,
            'payload' => $record['payload'],
            'calculation' => $calculationWithoutEvent,
        ], self::SIGNING_SECRET);
        self::assertSame($expectedChecksum, $record['audit_checksum']);

        // Replay with identical Idempotency-Key -> 200 OK, no extra quota consumed
        $replayResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            $payload,
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-f02-create-001',
            ],
        ));

        self::assertSame(200, $replayResponse->getStatusCode());
        /** @var array<string, mixed> $replayBody */
        $replayBody = $replayResponse->getData(true);
        self::assertTrue($replayBody['replayed']);
        self::assertSame($record['id'], $replayBody['data']['id']);
        self::assertSame(1, $replayBody['quota_units_consumed']);
    }

    public function testFxAndIndianGstIntraStateVsInterStateAccuracy(): void
    {
        // Intra-state (MH -> MH): USD 100 -> INR 8350, GST 18% split 9% CGST (751.50) + 9% SGST (751.50)
        $intraResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'INR',
                'destination_country' => 'IN',
                'supplier_state' => 'MH',
                'customer_state' => 'MH',
                'gst_rate' => 18,
                'line_items' => [
                    ['description' => 'Cloud Seat', 'unit_amount' => 100.00, 'quantity' => 1],
                ],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-in-intra-001',
            ],
        ));

        self::assertSame(201, $intraResponse->getStatusCode());
        /** @var array<string, mixed> $intraResult */
        $intraResult = $intraResponse->getData(true)['data']['result'];
        self::assertSame('IN_GST', $intraResult['tax_regime']);
        self::assertSame(83.5, (float) $intraResult['fx_rate']);
        self::assertSame('intra_state', $intraResult['tax_breakdown']['supply_type']);
        self::assertSame(751.5, (float) $intraResult['tax_breakdown']['cgst_amount_target']);
        self::assertSame(751.5, (float) $intraResult['tax_breakdown']['sgst_amount_target']);
        self::assertSame(0.0, (float) $intraResult['tax_breakdown']['igst_amount_target']);
        self::assertSame(8350.0, (float) $intraResult['totals']['subtotal_target']);
        self::assertSame(1503.0, (float) $intraResult['totals']['tax_total_target']);
        self::assertSame(9853.0, (float) $intraResult['totals']['grand_total_target']);

        // Inter-state (MH -> KA): USD 100 -> INR 8350, IGST 18% (1503.00), CGST = 0, SGST = 0
        $interResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'INR',
                'destination_country' => 'IN',
                'supplier_state' => 'MH',
                'customer_state' => 'KA',
                'gst_rate' => 18,
                'line_items' => [
                    ['description' => 'Cloud Seat', 'unit_amount' => 100.00, 'quantity' => 1],
                ],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-in-inter-001',
            ],
        ));

        self::assertSame(201, $interResponse->getStatusCode());
        /** @var array<string, mixed> $interResult */
        $interResult = $interResponse->getData(true)['data']['result'];
        self::assertSame('inter_state', $interResult['tax_breakdown']['supply_type']);
        self::assertSame(0.0, (float) $interResult['tax_breakdown']['cgst_amount_target']);
        self::assertSame(0.0, (float) $interResult['tax_breakdown']['sgst_amount_target']);
        self::assertSame(1503.0, (float) $interResult['tax_breakdown']['igst_amount_target']);
        self::assertSame(9853.0, (float) $interResult['totals']['grand_total_target']);
    }

    public function testEuVatReverseChargeAndUsSalesTaxAccuracy(): void
    {
        // EU B2B reverse charge (FR -> DE with valid VAT ID) => 0% VAT
        $euB2bResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'EUR',
                'target_currency' => 'EUR',
                'supplier_country' => 'FR',
                'destination_country' => 'DE',
                'customer_vat_id' => 'DE123456789',
                'line_items' => [
                    ['description' => 'B2B API Tier', 'unit_amount' => 500.00, 'quantity' => 1],
                ],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-eu-b2b-001',
            ],
        ));

        self::assertSame(201, $euB2bResponse->getStatusCode());
        /** @var array<string, mixed> $euB2bResult */
        $euB2bResult = $euB2bResponse->getData(true)['data']['result'];
        self::assertSame('EU_VAT', $euB2bResult['tax_regime']);
        self::assertTrue($euB2bResult['tax_breakdown']['reverse_charge']);
        self::assertSame(0.0, (float) $euB2bResult['totals']['tax_total_target']);
        self::assertSame(500.0, (float) $euB2bResult['totals']['grand_total_target']);

        // US California state sales tax (7.25%)
        $usResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'USD',
                'destination_country' => 'US',
                'customer_state' => 'CA',
                'line_items' => [
                    ['description' => 'Hardware Key', 'unit_amount' => 200.00, 'quantity' => 1],
                ],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-us-ca-001',
            ],
        ));

        self::assertSame(201, $usResponse->getStatusCode());
        /** @var array<string, mixed> $usResult */
        $usResult = $usResponse->getData(true)['data']['result'];
        self::assertSame('US_SALES_TAX', $usResult['tax_regime']);
        self::assertSame(7.25, (float) $usResult['tax_breakdown']['applied_rate_percent']);
        self::assertSame(14.5, (float) $usResult['totals']['tax_total_target']);
        self::assertSame(214.5, (float) $usResult['totals']['grand_total_target']);
    }

    public function testOptimisticUpdateAndStaleVersionConflict(): void
    {
        $created = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'GBP',
                'destination_country' => 'GB',
                'line_items' => [
                    ['description' => 'Starter Plan', 'unit_amount' => 100.00, 'quantity' => 1],
                ],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-update-001',
            ],
        ));

        $recordId = (string) $created->getData(true)['data']['id'];

        $updateOk = $this->controller->update(
            $this->jsonRequest(
                'PUT',
                '/api/v1/f02/multi-currency-tax/' . $recordId,
                [
                    'expected_version' => 1,
                    'line_items' => [
                        ['description' => 'Starter Plan', 'unit_amount' => 250.00, 'quantity' => 1],
                    ],
                ],
                ['X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE],
            ),
            $recordId,
        );

        self::assertSame(200, $updateOk->getStatusCode());
        /** @var array<string, mixed> $updatedRecord */
        $updatedRecord = $updateOk->getData(true)['data'];
        self::assertSame(2, $updatedRecord['version']);
        self::assertSame(197.5, (float) $updatedRecord['result']['totals']['subtotal_target']);

        // Stale version 1 must fail closed with 409 VERSION_CONFLICT
        $staleConflict = $this->controller->update(
            $this->jsonRequest(
                'PUT',
                '/api/v1/f02/multi-currency-tax/' . $recordId,
                [
                    'expected_version' => 1,
                    'line_items' => [
                        ['description' => 'Stale Attempt', 'unit_amount' => 999.00, 'quantity' => 1],
                    ],
                ],
                ['X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE],
            ),
            $recordId,
        );

        self::assertSame(409, $staleConflict->getStatusCode());
        self::assertSame('VERSION_CONFLICT', $staleConflict->getData(true)['error']['code']);
    }

    public function testSoftDeletePreservesImmutableQuotaLedgerAndPreventsResurrection(): void
    {
        $created = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'JPY',
                'destination_country' => 'JP',
                'line_items' => [
                    ['description' => 'Seat', 'unit_amount' => 10.00, 'quantity' => 1],
                ],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-delete-001',
            ],
        ));

        $recordId = (string) $created->getData(true)['data']['id'];
        self::assertSame(1, $this->repository->getConsumedQuotaUnits('tenant_a'));

        $deleteResponse = $this->controller->destroy(
            $this->jsonRequest(
                'DELETE',
                '/api/v1/f02/multi-currency-tax/' . $recordId,
                [],
                ['X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE],
            ),
            $recordId,
        );

        self::assertSame(200, $deleteResponse->getStatusCode());
        /** @var array<string, mixed> $deleteData */
        $deleteData = $deleteResponse->getData(true)['data'];
        self::assertSame('deleted', $deleteData['status']);
        self::assertFalse($deleteData['quota_refunded']);
        self::assertSame(1, $deleteData['quota_units_consumed']);
        self::assertSame(1, $this->repository->getConsumedQuotaUnits('tenant_a'));

        // Show must return 404
        $showAfterDelete = $this->controller->show(
            $this->jsonRequest('GET', '/api/v1/f02/multi-currency-tax/' . $recordId, [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]),
            $recordId,
        );
        self::assertSame(404, $showAfterDelete->getStatusCode());

        // Subsequent update must return 404 (cannot resurrect soft-deleted record)
        $resurrectAttempt = $this->controller->update(
            $this->jsonRequest(
                'PUT',
                '/api/v1/f02/multi-currency-tax/' . $recordId,
                [
                    'expected_version' => 1,
                    'line_items' => [
                        ['description' => 'Resurrect', 'unit_amount' => 50.00, 'quantity' => 1],
                    ],
                ],
                ['X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE],
            ),
            $recordId,
        );
        self::assertSame(404, $resurrectAttempt->getStatusCode());
        self::assertSame('RECORD_NOT_FOUND', $resurrectAttempt->getData(true)['error']['code']);
    }

    public function testValidationFailuresReturn400(): void
    {
        // 1. Exceeding 500 line-item backpressure cap
        $tooManyLines = [];
        for ($i = 0; $i < 501; $i++) {
            $tooManyLines[] = ['description' => 'Line ' . $i, 'unit_amount' => 1.00, 'quantity' => 1];
        }

        $capResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'USD',
                'destination_country' => 'US',
                'line_items' => $tooManyLines,
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-val-cap',
            ],
        ));
        self::assertSame(400, $capResponse->getStatusCode());
        self::assertSame('BATCH_LIMIT_EXCEEDED', $capResponse->getData(true)['error']['code']);

        // 2. Invalid currency
        $badCurrency = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'XYZ',
                'target_currency' => 'USD',
                'destination_country' => 'US',
                'line_items' => [['unit_amount' => 10.00, 'quantity' => 1]],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-val-curr',
            ],
        ));
        self::assertSame(400, $badCurrency->getStatusCode());
        self::assertSame('INVALID_CURRENCY', $badCurrency->getData(true)['error']['code']);

        // 3. Negative amount
        $negativeAmount = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'EUR',
                'destination_country' => 'DE',
                'line_items' => [['unit_amount' => -25.00, 'quantity' => 1]],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-val-neg',
            ],
        ));
        self::assertSame(400, $negativeAmount->getStatusCode());
        self::assertSame('INVALID_AMOUNT', $negativeAmount->getData(true)['error']['code']);
    }

    public function testMissingAndSpoofedCredentialsReturn401(): void
    {
        $spoofed = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'USD',
                'destination_country' => 'US',
                'line_items' => [['unit_amount' => 10.00, 'quantity' => 1]],
            ],
            [
                'X-Tenant-Id' => 'tenant_a',
                'X-Actor-Id' => 'spoofed_admin',
                'X-Actor-Roles' => 'admin',
                'Idempotency-Key' => 'idem-spoof-401',
            ],
        ));
        self::assertSame(401, $spoofed->getStatusCode());
        self::assertSame('UNAUTHENTICATED', $spoofed->getData(true)['error']['code']);

        $invalidToken = $this->controller->index($this->jsonRequest(
            'GET',
            '/api/v1/f02/multi-currency-tax',
            [],
            ['X-API-TOKEN' => 'non_existent_token'],
        ));
        self::assertSame(401, $invalidToken->getStatusCode());
    }

    public function testCrossTenantAccessAndForbiddenRoleReturn403(): void
    {
        // Cross-tenant header mismatch
        $crossHeader = $this->controller->index($this->jsonRequest(
            'GET',
            '/api/v1/f02/multi-currency-tax',
            [],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_READ,
                'X-Tenant-Id' => 'tenant_b',
            ],
        ));
        self::assertSame(403, $crossHeader->getStatusCode());
        self::assertSame('TENANT_HEADER_MISMATCH', $crossHeader->getData(true)['error']['code']);

        // Cross-tenant body mismatch
        $crossBody = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'tenant_id' => 'tenant_b',
                'source_currency' => 'USD',
                'target_currency' => 'USD',
                'destination_country' => 'US',
                'line_items' => [['unit_amount' => 10.00, 'quantity' => 1]],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-cross-body',
            ],
        ));
        self::assertSame(403, $crossBody->getStatusCode());
        self::assertSame('TENANT_MISMATCH', $crossBody->getData(true)['error']['code']);

        // billing:read can read index (200) but cannot execute mutating POST (403)
        $readOk = $this->controller->index($this->jsonRequest(
            'GET',
            '/api/v1/f02/multi-currency-tax',
            [],
            ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ],
        ));
        self::assertSame(200, $readOk->getStatusCode());

        $writeDenied = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'USD',
                'destination_country' => 'US',
                'line_items' => [['unit_amount' => 10.00, 'quantity' => 1]],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_READ,
                'Idempotency-Key' => 'idem-read-denied',
            ],
        ));
        self::assertSame(403, $writeDenied->getStatusCode());
        self::assertSame('FORBIDDEN_ROLE', $writeDenied->getData(true)['error']['code']);

        // Unrelated role cannot read index (403)
        $viewerDenied = $this->controller->index($this->jsonRequest(
            'GET',
            '/api/v1/f02/multi-currency-tax',
            [],
            ['X-API-TOKEN' => self::TOKEN_TENANT_A_VIEWER],
        ));
        self::assertSame(403, $viewerDenied->getStatusCode());
        self::assertSame('FORBIDDEN_ROLE', $viewerDenied->getData(true)['error']['code']);
    }

    public function testPerTenantRateLimitReturns429(): void
    {
        $strictGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 2,
        );
        $service = new F02MultiCurrencyTaxService($this->repository, $strictGuard);
        $controller = new F02MultiCurrencyTaxController(new InvoiseAuthGuard(), $service);

        $r1 = $controller->index($this->jsonRequest('GET', '/api/v1/f02/multi-currency-tax', [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]));
        $r2 = $controller->index($this->jsonRequest('GET', '/api/v1/f02/multi-currency-tax', [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]));
        $r3 = $controller->index($this->jsonRequest('GET', '/api/v1/f02/multi-currency-tax', [], ['X-API-TOKEN' => self::TOKEN_TENANT_A_READ]));

        self::assertSame(200, $r1->getStatusCode());
        self::assertSame(200, $r2->getStatusCode());
        self::assertSame(429, $r3->getStatusCode());
        self::assertSame('RATE_LIMITED', $r3->getData(true)['error']['code']);

        // Tenant B must remain completely unaffected by Tenant A's rate limit
        $tenantB = $controller->index($this->jsonRequest('GET', '/api/v1/f02/multi-currency-tax', [], ['X-API-TOKEN' => self::TOKEN_TENANT_B_WRITE]));
        self::assertSame(200, $tenantB->getStatusCode());
    }

    public function testPerTenantDegradedFallbackIsolation(): void
    {
        $this->service->setTenantDegraded('tenant_a', true);

        $tenantAResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'INR',
                'destination_country' => 'IN',
                'supplier_state' => 'MH',
                'customer_state' => 'KA',
                'line_items' => [['unit_amount' => 100.00, 'quantity' => 1]],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_A_WRITE,
                'Idempotency-Key' => 'idem-degraded-a',
            ],
        ));

        self::assertSame(201, $tenantAResponse->getStatusCode());
        /** @var array<string, mixed> $recordA */
        $recordA = $tenantAResponse->getData(true)['data'];
        self::assertTrue($recordA['degraded_fallback_used']);
        self::assertSame('offline_deterministic_fallback', $recordA['result']['fx_source']);
        self::assertSame(84.0, (float) $recordA['result']['fx_rate']);

        // Tenant B on the same service/guard instance must still use the live FX feed
        $tenantBResponse = $this->controller->execute($this->jsonRequest(
            'POST',
            '/api/v1/f02/multi-currency-tax',
            [
                'source_currency' => 'USD',
                'target_currency' => 'INR',
                'destination_country' => 'IN',
                'supplier_state' => 'MH',
                'customer_state' => 'KA',
                'line_items' => [['unit_amount' => 100.00, 'quantity' => 1]],
            ],
            [
                'X-API-TOKEN' => self::TOKEN_TENANT_B_WRITE,
                'Idempotency-Key' => 'idem-healthy-b',
            ],
        ));

        self::assertSame(201, $tenantBResponse->getStatusCode());
        /** @var array<string, mixed> $recordB */
        $recordB = $tenantBResponse->getData(true)['data'];
        self::assertFalse($recordB['degraded_fallback_used']);
        self::assertSame('live_fx_feed', $recordB['result']['fx_source']);
        self::assertSame(83.5, (float) $recordB['result']['fx_rate']);
    }

    /**
     * @param  array<int, string>  $roles
     */
    private function seedApiKey(string $id, string $tenantId, string $actorId, string $rawToken, array $roles): void
    {
        Capsule::table('invoise_api_keys')->insert([
            'id' => $id,
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'key_name' => $id,
            'token_hash' => InvoiseCrypto::sha256Hex($rawToken),
            'roles_json' => json_encode($roles, JSON_THROW_ON_ERROR),
            'is_revoked' => false,
            'expires_at' => null,
            'last_used_at' => null,
            'created_at' => gmdate('Y-m-d H:i:s'),
            'updated_at' => gmdate('Y-m-d H:i:s'),
        ]);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function jsonRequest(string $method, string $uri, array $body, array $headers = []): Request
    {
        $server = [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
        ];

        foreach ($headers as $name => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $name))] = $value;
        }

        $content = $body !== [] ? json_encode($body, JSON_THROW_ON_ERROR) : null;

        return Request::create($uri, $method, [], [], [], $server, $content);
    }
}
