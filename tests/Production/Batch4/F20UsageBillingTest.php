<?php

declare(strict_types=1);

namespace Tests\Production\Batch4;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Controllers\F20UsageBillingController;
use App\Production\Batch4\Repositories\F20UsageBillingRepository;
use App\Production\Batch4\Services\F20UsageBillingService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F20UsageBillingTest extends TestCase
{
    private const SIGNING_SECRET = 'batch4-f20-test-signing-secret-0123456789abcdef';

    private Capsule $capsule;
    private F20UsageBillingController $controller;
    private F20UsageBillingRepository $repository;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f20_alpha_secret_0001';
    private string $betaKey = 'inv_test_f20_beta_secret_0002';
    private string $readOnlyKey = 'inv_test_f20_readonly_secret_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('k', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();
        $schema->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });
        $schema->create('invoise_rj_billing_entitlements_f20', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48);
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('created_at')->useCurrent();
            $table->timestamp('updated_at')->useCurrent();
            $table->timestamp('deleted_at')->nullable();
            $table->unique(['tenant_id', 'idempotency_key']);
        });
        $schema->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 32);
            $table->string('record_id', 64);
            $table->integer('units_consumed');
            $table->string('audit_checksum', 128);
            $table->timestamp('recorded_at')->useCurrent();
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Billing Key',
            'token_hash' => hash('sha256', $this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Billing Key',
            'token_hash' => hash('sha256', $this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_readonly',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_viewer',
            'key_name' => 'Alpha Viewer Key',
            'token_hash' => hash('sha256', $this->readOnlyKey),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $this->repository = new F20UsageBillingRepository();
        $this->resilience = new TenantResilienceGuard();
        $service = new F20UsageBillingService($this->repository, $this->resilience);
        $this->controller = new F20UsageBillingController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(
        string $method,
        array $body,
        ?string $apiKey,
        string $idemKey = 'idem-f20-1',
        ?string $tenantHeader = null,
    ): Request {
        $req = Request::create('/api/v2/invoise_rj/usage-billing', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);
        if ($tenantHeader !== null) {
            $req->headers->set('X-Tenant-Id', $tenantHeader);
        }

        return $req;
    }

    /**
     * @return array<string, mixed>
     */
    private function validPayload(): array
    {
        return [
            'contract_version' => 'contracts.telemetry.otel.v1',
            'billing_window' => '2026-12',
            'plan_tier' => 'free',
            'meter_events' => [
                ['event_id' => 'evt_001', 'metric' => 'api_calls', 'quantity' => 700],
                ['event_id' => 'evt_001', 'metric' => 'api_calls', 'quantity' => 700],
                ['event_id' => 'evt_002', 'metric' => 'api_calls', 'quantity' => 550],
                ['event_id' => 'evt_003', 'metric' => 'invoice_sync', 'quantity' => 0],
            ],
        ];
    }

    public function testExecuteAggregatesDeduplicatedUsageCalculatesIntegerCentOverageAndReplaysIdempotently(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $json1 = json_decode((string) $res1->getContent(), true);
        self::assertSame('tenant_alpha', $json1['data']['tenant_id']);
        self::assertSame('com.meridian.r20.stripe_usage_metering_self_serve_billing.v1', $json1['event']['type']);
        self::assertSame('/api/v2/invoise_rj/stripe-usage-metering-self-serve-billing', $json1['event']['source']);
        self::assertSame('contracts.telemetry.otel.v1', $json1['data']['result']['contract_version']);

        // Deduplicated usage: 700 + 550 + 0 = 1250 (duplicate evt_001 dropped)
        $summary = $json1['data']['result']['usage_summary'];
        self::assertSame(4, $summary['raw_event_count']);
        self::assertSame(3, $summary['deduplicated_event_count']);
        self::assertSame(1, $summary['duplicate_events_dropped']);
        self::assertSame(1250, $summary['total_usage_units']);

        // Free tier: included_api_calls=1000, overage_unit_price_cents=5 -> 250 * 5 = 1250 cents
        $billing = $json1['data']['result']['billing'];
        self::assertSame(1000, $billing['included_api_calls']);
        self::assertSame(5, $billing['overage_unit_price_cents']);
        self::assertSame(250, $billing['overage_units']);
        self::assertSame(1250, $billing['overage_amount_cents']);
        self::assertSame(1250, $billing['total_amount_cents']);

        // Entitlement check < 10ms cached SLA
        $entitlement = $json1['data']['result']['entitlement_check'];
        self::assertSame(10, $entitlement['sla_budget_ms']);
        self::assertTrue($entitlement['within_sla']);
        self::assertFalse($entitlement['entitled']);

        // Idempotent replay -> 200 with same ID
        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
    }

    public function testWebhookSignatureVerificationAcceptsValidAndRejectsInvalidWith403(): void
    {
        $timestamp = 1766000000;
        $body = '{"id":"evt_stripe_123","type":"invoice.paid"}';
        $sigHex = hash_hmac('sha256', $timestamp . '.' . $body, self::SIGNING_SECRET);

        $valid = $this->validPayload();
        $valid['webhook_timestamp'] = $timestamp;
        $valid['webhook_body'] = $body;
        $valid['webhook_signature'] = 't=' . $timestamp . ',v1=' . $sigHex;

        $okRes = $this->controller->execute($this->makeRequest('POST', $valid, $this->alphaKey, 'idem-wh-ok'));
        self::assertSame(201, $okRes->getStatusCode());
        $okJson = json_decode((string) $okRes->getContent(), true);
        self::assertTrue($okJson['data']['result']['webhook_verification']['provided']);
        self::assertTrue($okJson['data']['result']['webhook_verification']['verified']);

        $bad = $valid;
        $bad['webhook_signature'] = 't=' . $timestamp . ',v1=' . str_repeat('a', 64);

        $badRes = $this->controller->execute($this->makeRequest('POST', $bad, $this->alphaKey, 'idem-wh-bad'));
        self::assertSame(403, $badRes->getStatusCode());
        $badJson = json_decode((string) $badRes->getContent(), true);
        self::assertSame('INVALID_WEBHOOK_SIGNATURE', $badJson['error']['code']);
    }

    public function testRejectsUnauthenticatedSpoofedTenantAndCrossTenantAccess(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null, 'idem-unauth'));
        self::assertSame(401, $unauth->getStatusCode());

        $spoofed = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-spoof', 'spoofed_tenant')
        );
        self::assertSame(403, $spoofed->getStatusCode());

        $forbiddenRole = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->readOnlyKey, 'idem-ro'));
        self::assertSame(403, $forbiddenRole->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id);
        self::assertSame(404, $idorShow->getStatusCode());

        $idorDelete = $this->controller->destroy($this->makeRequest('DELETE', [], $this->betaKey), $id);
        self::assertSame(404, $idorDelete->getStatusCode());
    }

    public function testRejectsInvalidWindowPlanTierAndNegativeQuantity(): void
    {
        $badWindow = $this->validPayload();
        $badWindow['billing_window'] = '2026-13';
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $badWindow, $this->alphaKey, 'idem-bad-win'))->getStatusCode());

        $badTier = $this->validPayload();
        $badTier['plan_tier'] = 'platinum';
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $badTier, $this->alphaKey, 'idem-bad-tier'))->getStatusCode());

        $badQty = $this->validPayload();
        $badQty['meter_events'] = [['event_id' => 'evt_neg', 'metric' => 'api_calls', 'quantity' => -10]];
        self::assertSame(422, $this->controller->execute($this->makeRequest('POST', $badQty, $this->alphaKey, 'idem-bad-qty'))->getStatusCode());
    }

    public function testListGetUpdateWithOptimisticLockAndConflict409(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', [], $this->readOnlyKey));
        self::assertSame(200, $listRes->getStatusCode());
        $listJson = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listJson['count']);

        $showRes = $this->controller->show($this->makeRequest('GET', [], $this->readOnlyKey), $id);
        self::assertSame(200, $showRes->getStatusCode());

        $updOk = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'plan_tier' => 'pro'], $this->alphaKey),
            $id
        );
        self::assertSame(200, $updOk->getStatusCode());
        $updJson = json_decode((string) $updOk->getContent(), true);
        self::assertSame(2, $updJson['data']['version']);
        self::assertSame('pro', $updJson['data']['result']['plan_tier']);
        self::assertSame(50000, $updJson['data']['result']['billing']['included_api_calls']);
        self::assertSame(0, $updJson['data']['result']['billing']['overage_units']);
        self::assertSame(0, $updJson['data']['result']['billing']['overage_amount_cents']);
        self::assertTrue($updJson['data']['result']['entitlement_check']['entitled']);

        $updConflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'plan_tier' => 'enterprise'], $this->alphaKey),
            $id
        );
        self::assertSame(409, $updConflict->getStatusCode());
    }

    public function testDegradedFallbackUsesLocalEntitlementSnapshotWithTenantIsolation(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg-alpha'));
        self::assertSame(201, $alphaRes->getStatusCode());
        $alphaJson = json_decode((string) $alphaRes->getContent(), true);
        self::assertTrue($alphaJson['data']['degraded_fallback_used']);
        self::assertSame('local_entitlement_snapshot', $alphaJson['data']['result']['fallback_mode']);
        self::assertSame('local_entitlement_snapshot', $alphaJson['data']['result']['entitlement_check']['cache_source']);

        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->betaKey, 'idem-deg-beta'));
        self::assertSame(201, $betaRes->getStatusCode());
        $betaJson = json_decode((string) $betaRes->getContent(), true);
        self::assertFalse($betaJson['data']['degraded_fallback_used']);
        self::assertSame('live_stripe_metering', $betaJson['data']['result']['fallback_mode']);
    }

    public function testSoftDeletePreservesImmutableQuotaAndPreventsResurrection(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-del'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(
            404,
            $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'plan_tier' => 'pro'], $this->alphaKey), $id)->getStatusCode()
        );
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id)->getStatusCode());
    }
}
