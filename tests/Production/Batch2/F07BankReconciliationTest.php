<?php

declare(strict_types=1);

namespace Tests\Production\Batch2;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Controllers\F07BankReconciliationController;
use App\Production\Batch2\Repositories\F07BankReconciliationRepository;
use App\Production\Batch2\Services\F07BankReconciliationService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F07BankReconciliationTest extends TestCase
{
    private const ENDPOINT = '/api/v2/invoise_rj/automated-bank-feed-reconciliation';
    private const SIGNING_SECRET = 'batch2-f07-production-signing-secret-32b!';

    private Capsule $capsule;
    private F07BankReconciliationController $controller;
    private F07BankReconciliationService $service;
    private TenantResilienceGuard $resilience;
    private string $alphaWriteToken = 'inv_f07_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f07_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f07_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $this->capsule->schema()->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64)->index();
            $table->string('actor_id', 64);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $this->capsule->schema()->create('invoise_rj_core_f07_state_f07', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('completed');
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('deleted_at')->nullable();
            $table->timestamps();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $this->capsule->schema()->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_f07_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f07_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f07_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $repo = new F07BankReconciliationRepository();
        $this->service = new F07BankReconciliationService($repo, $this->resilience);
        $this->controller = new F07BankReconciliationController(new InvoiseAuthGuard(), $this->service);
    }

    /**
     * @return array<string, mixed>
     */
    private function samplePayload(): array
    {
        return [
            'feed_target' => 'plaid_us_chase',
            'tolerance_cents' => 25,
            'transactions' => [
                [
                    'tx_id' => 'tx_exact_001',
                    'amount_cents' => 15000,
                    'currency' => 'USD',
                    'reference' => 'INV-2026-1001',
                    'booked_at' => '2026-12-18T10:00:00Z',
                ],
                [
                    'tx_id' => 'tx_fuzzy_002',
                    'amount_cents' => 24985,
                    'currency' => 'USD',
                    'reference' => 'PAYMENT INV20261002 WIRE',
                    'booked_at' => '2026-12-18T10:05:00Z',
                ],
                [
                    'tx_id' => 'tx_partial_003',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'reference' => 'INV-2026-1003',
                    'booked_at' => '2026-12-18T10:10:00Z',
                ],
                [
                    'tx_id' => 'tx_unmatched_004',
                    'amount_cents' => 9999,
                    'currency' => 'EUR',
                    'reference' => 'UNKNOWN-REF-999',
                    'booked_at' => '2026-12-18T10:15:00Z',
                ],
            ],
            'open_invoices' => [
                [
                    'invoice_id' => 'inv_1001',
                    'amount_cents' => 15000,
                    'currency' => 'USD',
                    'reference' => 'INV-2026-1001',
                    'due_at' => '2026-12-20T00:00:00Z',
                ],
                [
                    'invoice_id' => 'inv_1002',
                    'amount_cents' => 25000,
                    'currency' => 'USD',
                    'reference' => 'INV-2026-1002',
                    'due_at' => '2026-12-21T00:00:00Z',
                ],
                [
                    'invoice_id' => 'inv_1003',
                    'amount_cents' => 30000,
                    'currency' => 'USD',
                    'reference' => 'INV-2026-1003',
                    'due_at' => '2026-12-25T00:00:00Z',
                ],
            ],
        ];
    }

    public function test_reconciliation_engine_matches_exact_fuzzy_partial_and_records_unmatched_exceptions(): void
    {
        $req = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f07-engine-001');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('R20-F07', $body['feature_id']);
        self::assertFalse($body['replayed']);
        self::assertSame('com.meridian.r20.automated_bank_feed_reconciliation.v1', $body['event']['type']);
        self::assertSame(self::ENDPOINT, $body['event']['source']);
        self::assertSame('1.0', $body['event']['specversion']);

        $result = $body['data']['result'];
        self::assertSame(1, $result['summary']['exact_match_count']);
        self::assertSame(1, $result['summary']['fuzzy_match_count']);
        self::assertSame(1, $result['summary']['partial_allocation_count']);
        self::assertSame(1, $result['summary']['unmatched_count']);
        self::assertSame(49985, $result['summary']['total_reconciled_cents']);
        self::assertSame(9999, $result['summary']['total_unmatched_cents']);

        self::assertSame('exact', $result['matched'][0]['match_type']);
        self::assertSame(1.0, (float) $result['matched'][0]['match_score']);
        self::assertSame('fuzzy_tolerance', $result['matched'][1]['match_type']);
        self::assertSame(-15, $result['matched'][1]['variance_cents']);
        self::assertSame('partial_allocation', $result['matched'][2]['match_type']);
        self::assertSame(20000, $result['matched'][2]['remaining_invoice_cents']);
        self::assertSame('CURRENCY_MISMATCH', $result['unmatched_exceptions'][0]['reason']);
    }

    public function test_full_crud_lifecycle_idempotency_optimistic_lock_and_immutable_quota(): void
    {
        $payload = $this->samplePayload();
        $req = Request::create(self::ENDPOINT, 'POST', $payload);
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f07-crud-001');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $body['data']['id'];
        self::assertSame(4, $body['quota_units_consumed']);

        // Idempotent replay -> 200 without duplicating quota
        $replay = $this->controller->execute($req);
        self::assertSame(200, $replay->getStatusCode());
        $replayBody = json_decode((string) $replay->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($replayBody['replayed']);
        self::assertSame($recordId, $replayBody['data']['id']);
        self::assertSame(4, $replayBody['quota_units_consumed']);

        // List & Show
        $listReq = Request::create(self::ENDPOINT . '?limit=10', 'GET');
        $listReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $listResp = $this->controller->index($listReq);
        self::assertSame(200, $listResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listResp->headers->get('Cache-Control'));
        $listBody = json_decode((string) $listResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertCount(1, $listBody['data']);

        $showReq = Request::create(self::ENDPOINT . '/' . $recordId, 'GET');
        $showReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        self::assertSame(200, $this->controller->show($showReq, $recordId)->getStatusCode());

        // Optimistic locking update succeeds with expected_version=1
        $updPayload = $payload;
        $updPayload['expected_version'] = 1;
        $updPayload['tolerance_cents'] = 0;
        $updReq = Request::create(self::ENDPOINT . '/' . $recordId, 'PUT', $updPayload);
        $updReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $updResp = $this->controller->update($updReq, $recordId);
        self::assertSame(200, $updResp->getStatusCode());
        $updBody = json_decode((string) $updResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $updBody['data']['version']);

        // Stale expected_version=1 fails closed with 409 VERSION_CONFLICT
        $staleResp = $this->controller->update($updReq, $recordId);
        self::assertSame(409, $staleResp->getStatusCode());
        $staleBody = json_decode((string) $staleResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('VERSION_CONFLICT', $staleBody['error']['code']);

        // Soft-delete preserves immutable quota ledger (still 4) and blocks resurrection
        $delReq = Request::create(self::ENDPOINT . '/' . $recordId, 'DELETE');
        $delReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $delResp = $this->controller->destroy($delReq, $recordId);
        self::assertSame(200, $delResp->getStatusCode());
        $delBody = json_decode((string) $delResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(4, $delBody['quota_units_consumed']);

        $resurrectPayload = $payload;
        $resurrectPayload['expected_version'] = 2;
        $resurrectReq = Request::create(self::ENDPOINT . '/' . $recordId, 'PUT', $resurrectPayload);
        $resurrectReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(404, $this->controller->update($resurrectReq, $recordId)->getStatusCode());
    }

    public function test_sse_progress_stream_returns_event_stream_headers_and_frames(): void
    {
        $req = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f07-sse-001');
        $created = json_decode((string) $this->controller->execute($req)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $created['data']['id'];

        $sseReq = Request::create(self::ENDPOINT . '/' . $recordId . '/stream', 'GET');
        $sseReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $sseResp = $this->controller->stream($sseReq, $recordId);

        self::assertSame(200, $sseResp->getStatusCode());
        self::assertSame('text/event-stream', $sseResp->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $sseResp->headers->get('Cache-Control'));

        ob_start();
        $sseResp->sendContent();
        $streamed = (string) ob_get_clean();

        self::assertStringContainsString('event: reconciliation.progress', $streamed);
        self::assertStringContainsString($recordId, $streamed);
        self::assertStringContainsString('"progress":100', $streamed);
    }

    public function test_deterministic_exponential_jitter_backoff_schedule_is_repeatable_and_bounded(): void
    {
        $scheduleA1 = $this->service->computeRetryBackoffSchedule('idem-retry-001', 5, 500, 10000);
        $scheduleA2 = $this->service->computeRetryBackoffSchedule('idem-retry-001', 5, 500, 10000);
        $scheduleB = $this->service->computeRetryBackoffSchedule('idem-retry-002', 5, 500, 10000);

        self::assertSame($scheduleA1, $scheduleA2);
        self::assertCount(5, $scheduleA1);
        self::assertSame(500, $scheduleA1[0]['base_delay_ms']);
        self::assertSame(1000, $scheduleA1[1]['base_delay_ms']);
        self::assertSame(2000, $scheduleA1[2]['base_delay_ms']);
        self::assertSame(4000, $scheduleA1[3]['base_delay_ms']);
        self::assertSame(8000, $scheduleA1[4]['base_delay_ms']);

        foreach ($scheduleA1 as $entry) {
            self::assertLessThanOrEqual(10000, $entry['total_delay_ms']);
            self::assertGreaterThanOrEqual($entry['base_delay_ms'], $entry['total_delay_ms']);
        }

        // Distinct idempotency keys produce distinct deterministic jitter sequences
        self::assertNotSame(
            array_column($scheduleA1, 'jitter_ms'),
            array_column($scheduleB, 'jitter_ms'),
        );
    }

    public function test_per_downstream_target_circuit_breaker_opens_at_five_failures_with_isolation(): void
    {
        $failingPayload = $this->samplePayload();
        $failingPayload['feed_target'] = 'plaid_us_chase';
        $failingPayload['simulate_feed_failure'] = true;

        // 5 consecutive transient failures open the circuit for (tenant_alpha, plaid_us_chase)
        for ($i = 1; $i <= 5; $i++) {
            $failReq = Request::create(self::ENDPOINT, 'POST', $failingPayload);
            $failReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
            $failReq->headers->set('Idempotency-Key', 'idem-cb-fail-' . $i);
            $failResp = $this->controller->execute($failReq);
            self::assertSame(502, $failResp->getStatusCode());
        }

        // 6th call to same (tenant_alpha, plaid_us_chase) fails fast with 503 DOWNSTREAM_CIRCUIT_OPEN
        $blockedPayload = $this->samplePayload();
        $blockedPayload['feed_target'] = 'plaid_us_chase';
        $blockedReq = Request::create(self::ENDPOINT, 'POST', $blockedPayload);
        $blockedReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $blockedReq->headers->set('Idempotency-Key', 'idem-cb-blocked');
        $blockedResp = $this->controller->execute($blockedReq);
        self::assertSame(503, $blockedResp->getStatusCode());
        $blockedBody = json_decode((string) $blockedResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('DOWNSTREAM_CIRCUIT_OPEN', $blockedBody['error']['code']);

        // Different target for same tenant_alpha is unaffected (201)
        $otherTargetPayload = $this->samplePayload();
        $otherTargetPayload['feed_target'] = 'stripe_treasury';
        $otherTargetReq = Request::create(self::ENDPOINT, 'POST', $otherTargetPayload);
        $otherTargetReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $otherTargetReq->headers->set('Idempotency-Key', 'idem-cb-other-target');
        self::assertSame(201, $this->controller->execute($otherTargetReq)->getStatusCode());

        // Same target for tenant_beta is unaffected (201)
        $betaReq = Request::create(self::ENDPOINT, 'POST', $blockedPayload);
        $betaReq->headers->set('X-API-TOKEN', $this->betaWriteToken);
        $betaReq->headers->set('Idempotency-Key', 'idem-cb-beta-isolated');
        self::assertSame(201, $this->controller->execute($betaReq)->getStatusCode());
    }

    public function test_hmac_webhook_signature_accepts_valid_and_rejects_tampered_payload(): void
    {
        $payload = $this->samplePayload();
        $validSig = F07BankReconciliationService::computeWebhookSignature($payload, self::SIGNING_SECRET);

        $signedPayload = $payload;
        $signedPayload['webhook_signature'] = $validSig;

        $okReq = Request::create(self::ENDPOINT, 'POST', $signedPayload);
        $okReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $okReq->headers->set('Idempotency-Key', 'idem-hmac-ok');
        $okResp = $this->controller->execute($okReq);
        self::assertSame(201, $okResp->getStatusCode());
        $okBody = json_decode((string) $okResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($okBody['data']['result']['webhook_verified']);

        // Tamper with transaction amount while keeping original signature -> 401
        $tamperedPayload = $signedPayload;
        $tamperedPayload['transactions'][0]['amount_cents'] = 999999;
        $badReq = Request::create(self::ENDPOINT, 'POST', $tamperedPayload);
        $badReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badReq->headers->set('Idempotency-Key', 'idem-hmac-tampered');
        $badResp = $this->controller->execute($badReq);
        self::assertSame(401, $badResp->getStatusCode());
        $badBody = json_decode((string) $badResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('INVALID_WEBHOOK_SIGNATURE', $badBody['error']['code']);
    }

    public function test_degraded_tenant_uses_exact_match_only_fallback_without_affecting_other_tenants(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $reqA = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $reqA->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $reqA->headers->set('Idempotency-Key', 'idem-deg-alpha');
        $respA = $this->controller->execute($reqA);
        self::assertSame(201, $respA->getStatusCode());
        $bodyA = json_decode((string) $respA->getContent(), true, 512, JSON_THROW_ON_ERROR);

        self::assertTrue($bodyA['data']['degraded_fallback_used']);
        self::assertSame('completed_degraded', $bodyA['data']['status']);
        self::assertSame('deterministic_exact_match_fallback', $bodyA['data']['result']['execution_mode']);
        self::assertSame(1, $bodyA['data']['result']['summary']['exact_match_count']);
        self::assertSame(0, $bodyA['data']['result']['summary']['fuzzy_match_count']);
        self::assertSame(0, $bodyA['data']['result']['summary']['partial_allocation_count']);
        self::assertSame(3, $bodyA['data']['result']['summary']['unmatched_count']);

        // tenant_beta remains healthy with full matching
        $reqB = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $reqB->headers->set('X-API-TOKEN', $this->betaWriteToken);
        $reqB->headers->set('Idempotency-Key', 'idem-deg-beta');
        $bodyB = json_decode((string) $this->controller->execute($reqB)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($bodyB['data']['degraded_fallback_used']);
        self::assertSame(3, $bodyB['data']['result']['summary']['matched_count']);
    }

    public function test_fail_closed_auth_rejects_spoofed_headers_and_forbidden_roles(): void
    {
        // 401 on spoofed identity headers without real credential
        $spoofed = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $spoofed->headers->set('X-Tenant-Id', 'tenant_alpha');
        $spoofed->headers->set('X-Actor-Id', 'usr_spoofed');
        $spoofed->headers->set('X-Actor-Roles', 'admin');
        $spoofedResp = $this->controller->execute($spoofed);
        self::assertSame(401, $spoofedResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $spoofedResp->headers->get('Cache-Control'));

        // 403 on read-only role attempting write
        $forbidden = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $forbidden->headers->set('X-API-TOKEN', $this->alphaReadToken);
        self::assertSame(403, $this->controller->execute($forbidden)->getStatusCode());
    }

    public function test_cross_tenant_idor_returns_404_and_header_mismatch_returns_403(): void
    {
        $createReq = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $createReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $createReq->headers->set('Idempotency-Key', 'idem-idor-001');
        $created = json_decode((string) $this->controller->execute($createReq)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $created['data']['id'];

        // tenant_beta cannot read, stream, update, or delete tenant_alpha's record (404)
        $betaShow = Request::create(self::ENDPOINT . '/' . $recordId, 'GET');
        $betaShow->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->show($betaShow, $recordId)->getStatusCode());

        $betaStream = Request::create(self::ENDPOINT . '/' . $recordId . '/stream', 'GET');
        $betaStream->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->stream($betaStream, $recordId)->getStatusCode());

        $betaDel = Request::create(self::ENDPOINT . '/' . $recordId, 'DELETE');
        $betaDel->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->destroy($betaDel, $recordId)->getStatusCode());

        // Cross-tenant header mismatch returns 403
        $headerSpoof = Request::create(self::ENDPOINT, 'GET');
        $headerSpoof->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $headerSpoof->headers->set('X-Tenant-Id', 'tenant_beta');
        self::assertSame(403, $this->controller->index($headerSpoof)->getStatusCode());
    }

    public function test_rate_limit_429_and_input_validation_400(): void
    {
        // Missing Idempotency-Key -> 400
        $noIdem = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $noIdem->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(400, $this->controller->execute($noIdem)->getStatusCode());

        // Invalid transaction currency -> 400
        $badPayload = $this->samplePayload();
        $badPayload['transactions'][0]['currency'] = 'INVALID';
        $badReq = Request::create(self::ENDPOINT, 'POST', $badPayload);
        $badReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badReq->headers->set('Idempotency-Key', 'idem-bad-currency');
        self::assertSame(400, $this->controller->execute($badReq)->getStatusCode());

        // Tight token bucket -> 429 RATE_LIMITED on second request
        $tightGuard = new TenantResilienceGuard(5, 30, 1);
        $tightCtrl = new F07BankReconciliationController(
            new InvoiseAuthGuard(),
            new F07BankReconciliationService(new F07BankReconciliationRepository(), $tightGuard),
        );

        $r1 = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $r1->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r1->headers->set('Idempotency-Key', 'idem-rl-f07-1');
        self::assertSame(201, $tightCtrl->execute($r1)->getStatusCode());

        $r2 = Request::create(self::ENDPOINT, 'POST', $this->samplePayload());
        $r2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r2->headers->set('Idempotency-Key', 'idem-rl-f07-2');
        $rlResp = $tightCtrl->execute($r2);
        self::assertSame(429, $rlResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $rlResp->headers->get('Cache-Control'));
    }
}
