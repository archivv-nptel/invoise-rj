<?php

declare(strict_types=1);

namespace Tests\Production\Batch1;

use App\Production\Batch1\Controllers\F04CrmDealSyncController;
use App\Production\Batch1\Repositories\F04CrmDealSyncRepository;
use App\Production\Batch1\Services\F04CrmDealSyncService;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Config\Repository as ConfigRepository;
use Illuminate\Container\Container;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F04CrmDealSyncTest extends TestCase
{
    private const SIGNING_SECRET = 'r20_f04_test_signing_secret_32bytes_min_0123456789abcdef';

    private const TOKEN_TENANT_A_WRITE = 'tok_f04_tenant_a_write_secret_001';

    private const TOKEN_TENANT_A_READ = 'tok_f04_tenant_a_read_secret_002';

    private const TOKEN_TENANT_A_VIEWER = 'tok_f04_tenant_a_viewer_secret_003';

    private const TOKEN_TENANT_B_WRITE = 'tok_f04_tenant_b_write_secret_004';

    private Capsule $capsule;

    private F04CrmDealSyncRepository $repository;

    private TenantResilienceGuard $resilienceGuard;

    private F04CrmDealSyncService $service;

    private F04CrmDealSyncController $controller;

    protected function setUp(): void
    {
        parent::setUp();

        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);
        Container::getInstance()->instance('config', new ConfigRepository([
            'invoise_security' => [
                'signing_secret' => self::SIGNING_SECRET,
            ],
        ]));

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();

        $schema->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id');
            $table->string('actor_id');
            $table->string('key_name');
            $table->string('token_hash')->unique();
            $table->text('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $schema->create('invoise_rj_core_f04_state_f04', function (Blueprint $table): void {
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

        $schema->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('feature_id')->index();
            $table->string('record_id');
            $table->integer('units_consumed');
            $table->string('audit_checksum');
            $table->timestamp('recorded_at');
        });

        $this->seedApiKey('key_a_write', 'tenant_alpha', 'actor_a_1', self::TOKEN_TENANT_A_WRITE, ['crm:write', 'crm:read']);
        $this->seedApiKey('key_a_read', 'tenant_alpha', 'actor_a_2', self::TOKEN_TENANT_A_READ, ['crm:read']);
        $this->seedApiKey('key_a_viewer', 'tenant_alpha', 'actor_a_3', self::TOKEN_TENANT_A_VIEWER, ['viewer']);
        $this->seedApiKey('key_b_write', 'tenant_beta', 'actor_b_1', self::TOKEN_TENANT_B_WRITE, ['billing:write', 'billing:read']);

        $this->repository = new F04CrmDealSyncRepository();
        $this->resilienceGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 120,
        );
        $this->service = new F04CrmDealSyncService($this->repository, $this->resilienceGuard);
        $this->controller = new F04CrmDealSyncController(new InvoiseAuthGuard(), $this->service);
    }

    public function testPositiveDealToInvoiceExtractionCalibrationAndSourceSpans(): void
    {
        $sourceText = 'Deal DEAL-2026-9001 for Acme Robotics Corp reached closed_won in USD with Net 30 payment terms. Line: Annual Platform License billed at 12000.00 and Implementation Pack billed at 2500.00.';
        $payload = $this->validDealPayload([
            'source_text' => $sourceText,
            'billing_email' => 'ap@acmerobotics.example',
            'tax_rate' => 0.1,
        ]);

        $response = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $payload,
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-positive-001'],
        ));

        self::assertSame(201, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = $response->getData(true);
        self::assertSame('R20-F04', $body['feature_id']);
        self::assertFalse($body['idempotent_replay']);
        self::assertSame(1, $body['quota_units_consumed']);

        /** @var array<string, mixed> $record */
        $record = $body['data'];
        self::assertSame('tenant_alpha', $record['tenant_id']);
        self::assertSame('synced', $record['status']);
        self::assertSame(1, $record['version']);
        self::assertFalse($record['degraded_fallback_used']);
        self::assertGreaterThanOrEqual(0, $record['latency_ms']);
        self::assertSame(64, strlen((string) $record['audit_checksum']));
        self::assertSame(F04CrmDealSyncService::EVENT_TYPE, $record['event_type']);

        /** @var array<string, mixed> $result */
        $result = $record['result'];
        self::assertSame('primary_calibrated', $result['execution_mode']);
        self::assertSame('auto_create_invoice', $result['auto_sync_action']);

        /** @var array<string, mixed> $draft */
        $draft = $result['invoice_draft'];
        self::assertSame('DEAL-2026-9001', $draft['deal_id']);
        self::assertSame('Acme Robotics Corp', $draft['account_name']);
        self::assertSame('USD', $draft['currency']);
        self::assertSame(30, $draft['payment_terms_days']);
        self::assertSame(14500.0, (float) $draft['subtotal']);
        self::assertSame(1450.0, (float) $draft['tax_amount']);
        self::assertSame(15950.0, (float) $draft['total_amount']);

        /** @var array<string, mixed> $calibration */
        $calibration = $result['calibration'];
        self::assertSame('isotonic_platt_v1', $calibration['method']);
        self::assertGreaterThanOrEqual(0.85, (float) $calibration['calibrated_confidence']);
        self::assertSame('high', $calibration['calibration_band']);

        /** @var array<int, array<string, mixed>> $spans */
        $spans = $result['source_spans'];
        self::assertNotEmpty($spans);
        $dealSpanFound = false;
        foreach ($spans as $span) {
            self::assertTrue((bool) $span['verified']);
            self::assertGreaterThan((int) $span['start_offset'], (int) $span['end_offset']);
            if ($span['field'] === 'deal_id') {
                $dealSpanFound = true;
                self::assertSame('source_text', $span['source']);
                self::assertSame(
                    'DEAL-2026-9001',
                    substr($sourceText, (int) $span['start_offset'], (int) $span['end_offset'] - (int) $span['start_offset']),
                );
            }
        }
        self::assertTrue($dealSpanFound);

        /** @var array<string, mixed> $event */
        $event = $body['event'];
        self::assertSame('1.0', $event['specversion']);
        self::assertSame(F04CrmDealSyncService::EVENT_TYPE, $event['type']);
        self::assertSame('tenant_alpha', $event['tenantid']);
        self::assertSame(64, strlen((string) $event['signature_sha256']));

        // Verify read endpoints (index + show) with crm:read role
        $indexRes = $this->controller->index($this->makeJsonRequest('GET', '/api/v1/r20/f04', [], self::TOKEN_TENANT_A_READ));
        self::assertSame(200, $indexRes->getStatusCode());
        /** @var array<string, mixed> $indexBody */
        $indexBody = $indexRes->getData(true);
        self::assertSame(1, $indexBody['count']);

        $showRes = $this->controller->show($this->makeJsonRequest('GET', '/api/v1/r20/f04/' . $record['id'], [], self::TOKEN_TENANT_A_READ), (string) $record['id']);
        self::assertSame(200, $showRes->getStatusCode());
        /** @var array<string, mixed> $showBody */
        $showBody = $showRes->getData(true);
        self::assertSame($record['id'], $showBody['data']['id']);
    }

    public function testWebhookHmacVerificationPassAndFailClosedWithoutLeakingSecret(): void
    {
        $basePayload = $this->validDealPayload();
        $canonical = F04CrmDealSyncService::canonicalWebhookPayload($basePayload);
        $validSignature = InvoiseCrypto::hmacSha256($canonical, self::SIGNING_SECRET);

        $signedPayload = array_merge($basePayload, ['webhook_signature' => $validSignature]);

        $passResponse = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $signedPayload,
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-hmac-pass'],
        ));

        self::assertSame(201, $passResponse->getStatusCode());
        /** @var array<string, mixed> $passBody */
        $passBody = $passResponse->getData(true);
        self::assertTrue((bool) $passBody['data']['result']['webhook_signature_verified']);
        self::assertArrayNotHasKey('webhook_signature', $passBody['data']['payload']);

        // Invalid signature must fail closed with 401 and never leak signing secret
        $badPayload = array_merge($basePayload, ['webhook_signature' => str_repeat('a', 64)]);
        $failResponse = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $badPayload,
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-hmac-fail'],
        ));

        self::assertSame(401, $failResponse->getStatusCode());
        $rawErrorJson = (string) $failResponse->getContent();
        self::assertStringNotContainsString(self::SIGNING_SECRET, $rawErrorJson);
        self::assertStringNotContainsString($validSignature, $rawErrorJson);

        /** @var array<string, mixed> $failBody */
        $failBody = $failResponse->getData(true);
        self::assertSame('INVALID_WEBHOOK_SIGNATURE', $failBody['error']['code']);
    }

    public function testDegradedFallbackUnder35MsWithPerTenantIsolation(): void
    {
        $this->resilienceGuard->setTenantDegraded('tenant_alpha', true);

        $startedNs = hrtime(true);
        $alphaRes = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-degraded-alpha'],
        ));
        $elapsedMs = (hrtime(true) - $startedNs) / 1_000_000;

        self::assertSame(201, $alphaRes->getStatusCode());
        self::assertLessThan(35.0, $elapsedMs);

        /** @var array<string, mixed> $alphaBody */
        $alphaBody = $alphaRes->getData(true);
        self::assertTrue((bool) $alphaBody['data']['degraded_fallback_used']);
        self::assertSame('synced_degraded', $alphaBody['data']['status']);
        self::assertSame('degraded_heuristic', $alphaBody['data']['result']['execution_mode']);
        self::assertLessThan(35, (int) $alphaBody['data']['latency_ms']);

        // Tenant B must remain completely unaffected on primary calibrated pool
        $betaRes = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(['deal_id' => 'DEAL-BETA-101']),
            token: self::TOKEN_TENANT_B_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-primary-beta'],
        ));

        self::assertSame(201, $betaRes->getStatusCode());
        /** @var array<string, mixed> $betaBody */
        $betaBody = $betaRes->getData(true);
        self::assertFalse((bool) $betaBody['data']['degraded_fallback_used']);
        self::assertSame('primary_calibrated', $betaBody['data']['result']['execution_mode']);
    }

    public function testIdempotencyReplayReturns200WithoutDoubleChargingQuota(): void
    {
        $payload = $this->validDealPayload();

        $first = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $payload,
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-replay-001'],
        ));
        self::assertSame(201, $first->getStatusCode());
        /** @var array<string, mixed> $firstBody */
        $firstBody = $first->getData(true);

        $second = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $payload,
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-replay-001'],
        ));
        self::assertSame(200, $second->getStatusCode());
        /** @var array<string, mixed> $secondBody */
        $secondBody = $second->getData(true);

        self::assertTrue($secondBody['idempotent_replay']);
        self::assertSame($firstBody['data']['id'], $secondBody['data']['id']);
        self::assertSame(1, $secondBody['quota_units_consumed']);
        self::assertSame(1, $this->repository->getConsumedQuotaUnits('tenant_alpha'));
    }

    public function testOptimisticLockingUpdateAndStaleVersionConflict409(): void
    {
        $created = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-lock-001'],
        ));
        /** @var array<string, mixed> $createdBody */
        $createdBody = $created->getData(true);
        $recordId = (string) $createdBody['data']['id'];

        $updateOk = $this->controller->update(
            $this->makeJsonRequest(
                method: 'PUT',
                uri: '/api/v1/r20/f04/' . $recordId,
                body: [
                    'expected_version' => 1,
                    'payment_terms_days' => 45,
                ],
                token: self::TOKEN_TENANT_A_WRITE,
            ),
            $recordId,
        );
        self::assertSame(200, $updateOk->getStatusCode());
        /** @var array<string, mixed> $updatedBody */
        $updatedBody = $updateOk->getData(true);
        self::assertSame(2, $updatedBody['data']['version']);
        self::assertSame(45, $updatedBody['data']['result']['invoice_draft']['payment_terms_days']);

        // Stale version 1 must fail with 409 VERSION_CONFLICT
        $staleUpdate = $this->controller->update(
            $this->makeJsonRequest(
                method: 'PUT',
                uri: '/api/v1/r20/f04/' . $recordId,
                body: [
                    'expected_version' => 1,
                    'payment_terms_days' => 60,
                ],
                token: self::TOKEN_TENANT_A_WRITE,
            ),
            $recordId,
        );
        self::assertSame(409, $staleUpdate->getStatusCode());
        /** @var array<string, mixed> $conflictBody */
        $conflictBody = $staleUpdate->getData(true);
        self::assertSame('VERSION_CONFLICT', $conflictBody['error']['code']);
    }

    public function testSoftDeletePreservesImmutableQuotaAndPreventsResurrection(): void
    {
        $created = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-delete-001'],
        ));
        /** @var array<string, mixed> $createdBody */
        $createdBody = $created->getData(true);
        $recordId = (string) $createdBody['data']['id'];
        self::assertSame(1, $this->repository->getConsumedQuotaUnits('tenant_alpha'));

        $deleteRes = $this->controller->destroy(
            $this->makeJsonRequest('DELETE', '/api/v1/r20/f04/' . $recordId, [], self::TOKEN_TENANT_A_WRITE),
            $recordId,
        );
        self::assertSame(200, $deleteRes->getStatusCode());
        /** @var array<string, mixed> $deleteBody */
        $deleteBody = $deleteRes->getData(true);
        self::assertFalse($deleteBody['data']['quota_refunded']);
        self::assertSame(1, $deleteBody['data']['quota_units_consumed']);
        self::assertSame(1, $this->repository->getConsumedQuotaUnits('tenant_alpha'));

        // Show must return 404 after soft delete
        $showRes = $this->controller->show(
            $this->makeJsonRequest('GET', '/api/v1/r20/f04/' . $recordId, [], self::TOKEN_TENANT_A_READ),
            $recordId,
        );
        self::assertSame(404, $showRes->getStatusCode());

        // Anti-resurrection: update on soft-deleted record must return 404
        $resurrectRes = $this->controller->update(
            $this->makeJsonRequest(
                method: 'PUT',
                uri: '/api/v1/r20/f04/' . $recordId,
                body: ['expected_version' => 1, 'payment_terms_days' => 15],
                token: self::TOKEN_TENANT_A_WRITE,
            ),
            $recordId,
        );
        self::assertSame(404, $resurrectRes->getStatusCode());
        /** @var array<string, mixed> $resurrectBody */
        $resurrectBody = $resurrectRes->getData(true);
        self::assertSame('RECORD_NOT_FOUND', $resurrectBody['error']['code']);
    }

    public function testValidationErrorsReturn400(): void
    {
        // Missing Idempotency-Key
        $missingIdem = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_WRITE,
        ));
        self::assertSame(400, $missingIdem->getStatusCode());
        /** @var array<string, mixed> $missingIdemBody */
        $missingIdemBody = $missingIdem->getData(true);
        self::assertSame('MISSING_IDEMPOTENCY_KEY', $missingIdemBody['error']['code']);

        // Unsupported currency
        $badCurrency = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(['currency' => 'ZZZ']),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-bad-currency'],
        ));
        self::assertSame(400, $badCurrency->getStatusCode());

        // Negative unit_price
        $badLineItem = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload([
                'line_items' => [
                    ['description' => 'Invalid', 'quantity' => 1, 'unit_price' => -50.0, 'amount' => -50.0],
                ],
            ]),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-bad-item'],
        ));
        self::assertSame(400, $badLineItem->getStatusCode());

        // Out-of-range payment_terms_days
        $badTerms = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(['payment_terms_days' => 999]),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-bad-terms'],
        ));
        self::assertSame(400, $badTerms->getStatusCode());
    }

    public function testUnauthenticatedAndSpoofedHeadersReturn401(): void
    {
        $unauth = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: null,
            headers: [
                'Idempotency-Key' => 'idem-f04-spoof-001',
                'X-Tenant-Id' => 'tenant_alpha',
                'X-Actor-Id' => 'spoofed_admin',
                'X-Actor-Roles' => 'admin,crm:write',
            ],
        ));

        self::assertSame(401, $unauth->getStatusCode());
        /** @var array<string, mixed> $body */
        $body = $unauth->getData(true);
        self::assertSame('UNAUTHENTICATED', $body['error']['code']);
    }

    public function testCrossTenantAccessAndForbiddenRolesReturn403Or404(): void
    {
        // Header tenant mismatch -> 403
        $headerMismatch = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: [
                'Idempotency-Key' => 'idem-f04-cross-header',
                'X-Tenant-Id' => 'tenant_beta',
            ],
        ));
        self::assertSame(403, $headerMismatch->getStatusCode());

        // Body tenant mismatch -> 403
        $bodyMismatch = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(['tenant_id' => 'tenant_beta']),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-cross-body'],
        ));
        self::assertSame(403, $bodyMismatch->getStatusCode());

        // Read-only role attempting mutating execute -> 403
        $readOnlyWrite = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_READ,
            headers: ['Idempotency-Key' => 'idem-f04-forbidden-write'],
        ));
        self::assertSame(403, $readOnlyWrite->getStatusCode());

        // Unprivileged viewer role attempting read index -> 403
        $viewerRead = $this->controller->index($this->makeJsonRequest(
            method: 'GET',
            uri: '/api/v1/r20/f04',
            body: [],
            token: self::TOKEN_TENANT_A_VIEWER,
        ));
        self::assertSame(403, $viewerRead->getStatusCode());

        // Cross-tenant record isolation: Tenant A creates record, Tenant B cannot view it
        $createdA = $this->controller->execute($this->makeJsonRequest(
            method: 'POST',
            uri: '/api/v1/r20/f04',
            body: $this->validDealPayload(),
            token: self::TOKEN_TENANT_A_WRITE,
            headers: ['Idempotency-Key' => 'idem-f04-tenant-a-owned'],
        ));
        /** @var array<string, mixed> $createdABody */
        $createdABody = $createdA->getData(true);
        $recordIdA = (string) $createdABody['data']['id'];

        $crossShow = $this->controller->show(
            $this->makeJsonRequest('GET', '/api/v1/r20/f04/' . $recordIdA, [], self::TOKEN_TENANT_B_WRITE),
            $recordIdA,
        );
        self::assertSame(404, $crossShow->getStatusCode());
    }

    public function testPerTenantRateLimitReturns429WithoutAffectingOtherTenants(): void
    {
        $tightGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 2,
        );
        $limitedService = new F04CrmDealSyncService($this->repository, $tightGuard);
        $limitedController = new F04CrmDealSyncController(new InvoiseAuthGuard(), $limitedService);

        $r1 = $limitedController->execute($this->makeJsonRequest(
            'POST',
            '/api/v1/r20/f04',
            $this->validDealPayload(['deal_id' => 'DEAL-RL-1']),
            self::TOKEN_TENANT_A_WRITE,
            ['Idempotency-Key' => 'idem-rl-1'],
        ));
        $r2 = $limitedController->execute($this->makeJsonRequest(
            'POST',
            '/api/v1/r20/f04',
            $this->validDealPayload(['deal_id' => 'DEAL-RL-2']),
            self::TOKEN_TENANT_A_WRITE,
            ['Idempotency-Key' => 'idem-rl-2'],
        ));
        $r3 = $limitedController->execute($this->makeJsonRequest(
            'POST',
            '/api/v1/r20/f04',
            $this->validDealPayload(['deal_id' => 'DEAL-RL-3']),
            self::TOKEN_TENANT_A_WRITE,
            ['Idempotency-Key' => 'idem-rl-3'],
        ));

        self::assertSame(201, $r1->getStatusCode());
        self::assertSame(201, $r2->getStatusCode());
        self::assertSame(429, $r3->getStatusCode());
        /** @var array<string, mixed> $r3Body */
        $r3Body = $r3->getData(true);
        self::assertSame('RATE_LIMITED', $r3Body['error']['code']);
        self::assertTrue((bool) $r3Body['error']['retryable']);

        // Tenant B still has its own independent bucket
        $betaRes = $limitedController->execute($this->makeJsonRequest(
            'POST',
            '/api/v1/r20/f04',
            $this->validDealPayload(['deal_id' => 'DEAL-RL-BETA']),
            self::TOKEN_TENANT_B_WRITE,
            ['Idempotency-Key' => 'idem-rl-beta'],
        ));
        self::assertSame(201, $betaRes->getStatusCode());
    }

    /**
     * @param  array<int, string>  $roles
     */
    private function seedApiKey(
        string $id,
        string $tenantId,
        string $actorId,
        string $rawToken,
        array $roles,
    ): void {
        $now = gmdate('Y-m-d H:i:s');
        $this->capsule->getConnection()->table('invoise_api_keys')->insert([
            'id' => $id,
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'key_name' => $id,
            'token_hash' => InvoiseCrypto::sha256Hex($rawToken),
            'roles_json' => json_encode($roles, JSON_THROW_ON_ERROR),
            'is_revoked' => false,
            'expires_at' => null,
            'last_used_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validDealPayload(array $overrides = []): array
    {
        return array_merge([
            'deal_id' => 'DEAL-2026-9001',
            'account_name' => 'Acme Robotics Corp',
            'deal_stage' => 'closed_won',
            'currency' => 'USD',
            'payment_terms_days' => 30,
            'crm_provider' => 'hubspot',
            'line_items' => [
                [
                    'sku' => 'PLAT-ANN',
                    'description' => 'Annual Platform License',
                    'quantity' => 1,
                    'unit_price' => 12000.0,
                    'amount' => 12000.0,
                ],
                [
                    'sku' => 'IMPL-01',
                    'description' => 'Implementation Pack',
                    'quantity' => 1,
                    'unit_price' => 2500.0,
                    'amount' => 2500.0,
                ],
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeJsonRequest(
        string $method,
        string $uri,
        array $body = [],
        ?string $token = null,
        array $headers = [],
    ): Request {
        $server = [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_ACCEPT' => 'application/json',
        ];

        if ($token !== null) {
            $server['HTTP_X_API_TOKEN'] = $token;
        }

        foreach ($headers as $key => $value) {
            $server['HTTP_' . strtoupper(str_replace('-', '_', $key))] = $value;
        }

        $content = $body !== [] ? json_encode($body, JSON_THROW_ON_ERROR) : '';

        return Request::create($uri, $method, [], [], [], $server, $content);
    }
}
