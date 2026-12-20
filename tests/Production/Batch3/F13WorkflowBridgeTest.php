<?php

declare(strict_types=1);

namespace Tests\Production\Batch3;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Controllers\F13WorkflowBridgeController;
use App\Production\Batch3\Repositories\F13WorkflowBridgeRepository;
use App\Production\Batch3\Services\F13WorkflowBridgeService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F13WorkflowBridgeTest extends TestCase
{
    private Capsule $capsule;
    private F13WorkflowBridgeService $service;
    private F13WorkflowBridgeController $controller;
    private TenantResilienceGuard $resilience;
    private string $signingSecret = 'batch3-f13-production-signing-secret-32b!';
    private string $alphaWriteToken = 'inv_f13_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f13_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f13_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . $this->signingSecret);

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

        $this->capsule->schema()->create('invoise_rj_cloudevents_outbox_f13', function (Blueprint $table): void {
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
            'id' => 'key_f13_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f13_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f13_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $this->service = new F13WorkflowBridgeService(new F13WorkflowBridgeRepository(), $this->resilience);
        $this->controller = new F13WorkflowBridgeController(new InvoiseAuthGuard(), $this->service);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_schema' => F13WorkflowBridgeService::CONTRACT_SCHEMA,
            'specversion' => '1.0',
            'event_type' => 'com.meridian.billing.invoice.issued.v1',
            'source' => '/api/v2/invoise_rj/invoices',
            'subject' => 'inv_2026_8842',
            'workflow_id' => 'wf_durable_invoice_8842',
            'target_url' => 'https://hooks.partner-erp.example/v1/cloudevents',
            'max_attempts' => 3,
            'attempt_count' => 0,
            'event_data' => [
                'invoice_id' => 'inv_2026_8842',
                'amount_cents' => 149500,
                'currency' => 'USD',
            ],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, array $body = [], array $headers = []): Request
    {
        $req = Request::create(F13WorkflowBridgeService::SOURCE, $method, $body);
        foreach ($headers as $k => $v) {
            $req->headers->set($k, $v);
        }

        return $req;
    }

    public function test_full_crud_idempotency_optimistic_lock_hmac_signature_and_immutable_quota(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-001',
        ];

        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(201, $createRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createRes->headers->get('Cache-Control'));

        $created = json_decode((string) $createRes->getContent(), true);
        self::assertFalse($created['replayed']);
        self::assertSame('enqueued', $created['data']['status']);
        self::assertSame(F13WorkflowBridgeService::EVENT_TYPE, $created['event']['type']);
        self::assertSame(F13WorkflowBridgeService::CONTRACT_ID, $created['data']['result']['contract']['id']);
        self::assertSame(F13WorkflowBridgeService::CONTRACT_SCHEMA, $created['data']['result']['contract']['schema']);

        $signature = (string) $created['data']['result']['outbox']['delivery_signature_hmac_sha256'];
        self::assertSame(64, strlen($signature));
        self::assertTrue($this->service->verifyDeliverySignature($created['data'], $signature, $this->signingSecret));
        self::assertFalse($this->service->verifyDeliverySignature($created['data'], str_repeat('0', 64), $this->signingSecret));

        // Idempotent replay returns 200 without duplicating quota
        $replayRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(200, $replayRes->getStatusCode());
        $replayed = json_decode((string) $replayRes->getContent(), true);
        self::assertTrue($replayed['replayed']);
        self::assertSame($created['data']['id'], $replayed['data']['id']);

        $recordId = (string) $created['data']['id'];

        // List & Get with read-only token
        $readHeaders = ['Authorization' => 'Bearer ' . $this->alphaReadToken];
        $listRes = $this->controller->index($this->makeRequest('GET', ['limit' => '10'], $readHeaders));
        self::assertSame(200, $listRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        $listed = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listed['count']);

        $showRes = $this->controller->show($this->makeRequest('GET', [], $readHeaders), $recordId);
        self::assertSame(200, $showRes->getStatusCode());
        self::assertSame($recordId, json_decode((string) $showRes->getContent(), true)['data']['id']);

        // Optimistic lock update v1 -> v2
        $updatePayload = $this->validPayload(['expected_version' => 1, 'dispatch_status' => 'dispatched']);
        $updateRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(200, $updateRes->getStatusCode());
        $updated = json_decode((string) $updateRes->getContent(), true);
        self::assertSame(2, $updated['data']['version']);
        self::assertSame('dispatched', $updated['data']['status']);

        // Stale expected_version -> 409 VERSION_CONFLICT
        $staleRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(409, $staleRes->getStatusCode());
        self::assertStringContainsString('VERSION_CONFLICT', (string) $staleRes->getContent());

        // Soft delete preserves immutable quota ledger and blocks resurrection
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $headers), $recordId);
        self::assertSame(200, $delRes->getStatusCode());
        $ledgerSum = (int) $this->capsule->getConnection()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant_alpha')
            ->where('feature_id', 'R20-F13')
            ->sum('units_consumed');
        self::assertSame(1, $ledgerSum);

        $resurrectPayload = $this->validPayload(['expected_version' => 2, 'dispatch_status' => 'acknowledged']);
        $resurrectRes = $this->controller->update($this->makeRequest('PUT', $resurrectPayload, $headers), $recordId);
        self::assertSame(404, $resurrectRes->getStatusCode());
    }

    public function test_rejects_invalid_cloudevents_envelopes_and_own05_contract_mismatch_with_400(): void
    {
        $invalidCases = [
            'wrong_specversion' => $this->validPayload(['specversion' => '0.3']),
            'empty_event_type' => $this->validPayload(['event_type' => '   ']),
            'empty_source' => $this->validPayload(['source' => '']),
            'empty_subject' => $this->validPayload(['subject' => '']),
            'empty_workflow_id' => $this->validPayload(['workflow_id' => '']),
            'non_array_event_data' => $this->validPayload(['event_data' => 'not-an-array']),
            'wrong_contract_schema' => $this->validPayload(['contract_schema' => 'contracts.workflow.legacy.v0']),
        ];

        $idx = 0;
        foreach ($invalidCases as $label => $payload) {
            $idx++;
            $res = $this->controller->execute($this->makeRequest('POST', $payload, [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
                'Idempotency-Key' => 'idem-f13-invalid-' . $idx,
            ]));
            self::assertSame(400, $res->getStatusCode(), "Expected 400 for case: {$label}");
            self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));
        }
    }

    public function test_ssrf_validator_blocks_unsafe_schemes_private_ips_loopback_metadata_and_crlf(): void
    {
        $unsafeUrls = [
            'http://hooks.partner.example/events',
            'https://localhost/webhook',
            'https://billing.local/webhook',
            'https://workflow.internal/webhook',
            'https://127.0.0.1/webhook',
            'https://127.10.20.30/webhook',
            'https://169.254.169.254/latest/meta-data/',
            'https://10.0.1.25/webhook',
            'https://172.16.0.9/webhook',
            'https://172.31.255.254/webhook',
            'https://192.168.1.100/webhook',
            'https://[::1]/webhook',
            "https://hooks.partner.example/events\r\nX-Injected: evil",
        ];

        foreach ($unsafeUrls as $idx => $url) {
            $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload([
                'target_url' => $url,
            ]), [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
                'Idempotency-Key' => 'idem-f13-ssrf-' . $idx,
            ]));

            self::assertSame(400, $res->getStatusCode(), "Expected 400 SSRF_BLOCKED for URL: {$url}");
            self::assertStringContainsString('SSRF_BLOCKED', (string) $res->getContent());
        }
    }

    public function test_durable_dispatch_state_machine_transitions_enqueued_dispatched_acknowledged(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-fsm-ack',
        ];

        $created = json_decode((string) $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['max_attempts' => 4]), $headers),
        )->getContent(), true);
        $recordId = (string) $created['data']['id'];
        self::assertSame('enqueued', $created['data']['status']);
        self::assertSame(0, $created['data']['result']['outbox']['attempt_count']);

        // enqueued -> dispatched (attempt_count increments to 1)
        $dispatchRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'dispatch_status' => 'dispatched'], $headers),
            $recordId,
        );
        self::assertSame(200, $dispatchRes->getStatusCode());
        $dispatched = json_decode((string) $dispatchRes->getContent(), true);
        self::assertSame('dispatched', $dispatched['data']['status']);
        self::assertSame(1, $dispatched['data']['result']['outbox']['attempt_count']);
        self::assertTrue($this->service->verifyDeliverySignature(
            $dispatched['data'],
            (string) $dispatched['data']['result']['outbox']['delivery_signature_hmac_sha256'],
            $this->signingSecret,
        ));

        // dispatched -> acknowledged
        $ackRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 2, 'dispatch_status' => 'acknowledged'], $headers),
            $recordId,
        );
        self::assertSame(200, $ackRes->getStatusCode());
        $acked = json_decode((string) $ackRes->getContent(), true);
        self::assertSame('acknowledged', $acked['data']['status']);
        self::assertTrue($acked['data']['result']['outbox']['acknowledged']);

        // Terminal acknowledged state blocks further transitions with 409
        $postTerminal = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 3, 'dispatch_status' => 'dispatched'], $headers),
            $recordId,
        );
        self::assertSame(409, $postTerminal->getStatusCode());
        self::assertStringContainsString('INVALID_STATE_TRANSITION', (string) $postTerminal->getContent());
    }

    public function test_retry_policy_bounds_and_dead_letter_transition_when_attempts_exhausted(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-retry-low',
        ];

        $tooLow = $this->controller->execute($this->makeRequest('POST', $this->validPayload(['max_attempts' => 0]), $headers));
        self::assertSame(400, $tooLow->getStatusCode());
        self::assertStringContainsString('INVALID_RETRY_POLICY', (string) $tooLow->getContent());

        $tooHigh = $this->controller->execute($this->makeRequest('POST', $this->validPayload(['max_attempts' => 11]), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-retry-high',
        ]));
        self::assertSame(400, $tooHigh->getStatusCode());

        // Create with max_attempts = 2
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(['max_attempts' => 2]), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-dlq',
        ]));
        self::assertSame(201, $createRes->getStatusCode());
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        // Attempt 1 -> dispatched
        $attempt1 = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'dispatch_status' => 'dispatched'], $headers),
            $recordId,
        );
        self::assertSame(200, $attempt1->getStatusCode());
        $a1Body = json_decode((string) $attempt1->getContent(), true);
        self::assertSame('dispatched', $a1Body['data']['status']);
        self::assertSame(1, $a1Body['data']['result']['outbox']['attempt_count']);

        // Attempt 2 reaches max_attempts (2 >= 2) -> dead_lettered
        $attempt2 = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 2, 'dispatch_status' => 'dispatched'], $headers),
            $recordId,
        );
        self::assertSame(200, $attempt2->getStatusCode());
        $a2Body = json_decode((string) $attempt2->getContent(), true);
        self::assertSame('dead_lettered', $a2Body['data']['status']);
        self::assertTrue($a2Body['data']['result']['outbox']['dead_lettered']);
        self::assertSame(2, $a2Body['data']['result']['outbox']['attempt_count']);

        // Dead-lettered is terminal -> 409
        $afterDlq = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 3, 'dispatch_status' => 'dispatched'], $headers),
            $recordId,
        );
        self::assertSame(409, $afterDlq->getStatusCode());
    }

    public function test_ses2_degraded_fallback_spools_locally_per_tenant_without_dropping_event(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-degraded-alpha',
        ]));
        self::assertSame(201, $alphaRes->getStatusCode());
        $alphaBody = json_decode((string) $alphaRes->getContent(), true);
        self::assertSame('spooled_degraded', $alphaBody['data']['status']);
        self::assertTrue($alphaBody['data']['degraded_fallback_used']);
        self::assertTrue($alphaBody['data']['result']['outbox']['spooled_locally']);
        self::assertSame('local_outbox_spool_fallback', $alphaBody['data']['result']['outbox']['delivery_mode']);

        // Beta tenant remains healthy (strict per-tenant isolation)
        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
            'Idempotency-Key' => 'idem-f13-healthy-beta',
        ]));
        self::assertSame(201, $betaRes->getStatusCode());
        $betaBody = json_decode((string) $betaRes->getContent(), true);
        self::assertSame('enqueued', $betaBody['data']['status']);
        self::assertFalse($betaBody['data']['degraded_fallback_used']);

        // Once tenant_alpha recovers, spooled event transitions cleanly to dispatched
        $this->resilience->setTenantDegraded('tenant_alpha', false);
        $recoverRes = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'dispatch_status' => 'dispatched'], [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            ]),
            (string) $alphaBody['data']['id'],
        );
        self::assertSame(200, $recoverRes->getStatusCode());
        self::assertSame('dispatched', json_decode((string) $recoverRes->getContent(), true)['data']['status']);
    }

    public function test_enforces_fail_closed_auth_rbac_and_cross_tenant_idor_isolation(): void
    {
        // Spoofed raw headers without valid Bearer token -> 401
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'x-tenant-id' => 'tenant_alpha',
            'x-actor-id' => 'spoofed_admin',
            'x-actor-roles' => 'admin,billing:write',
            'Idempotency-Key' => 'idem-f13-spoof',
        ]));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        // Read-only key cannot write -> 403
        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
            'Idempotency-Key' => 'idem-f13-ro',
        ]));
        self::assertSame(403, $forbidden->getStatusCode());

        // Cross-tenant IDOR: beta cannot read, update, or delete alpha's outbox record -> 404
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-idor',
        ]));
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        $betaHeaders = ['Authorization' => 'Bearer ' . $this->betaWriteToken];
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $betaHeaders), $recordId)->getStatusCode());
        self::assertSame(404, $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'dispatch_status' => 'dispatched'], $betaHeaders),
            $recordId,
        )->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $betaHeaders), $recordId)->getStatusCode());
    }

    public function test_per_tenant_rate_limiting_enforces_429_with_no_store_header(): void
    {
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightCtrl = new F13WorkflowBridgeController(
            new InvoiseAuthGuard(),
            new F13WorkflowBridgeService(new F13WorkflowBridgeRepository(), $tightGuard),
        );

        $first = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-rl-1',
        ]));
        self::assertSame(201, $first->getStatusCode());

        $second = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f13-rl-2',
        ]));
        self::assertSame(429, $second->getStatusCode());
        self::assertStringContainsString('RATE_LIMITED', (string) $second->getContent());
        self::assertStringContainsString('no-store', (string) $second->headers->get('Cache-Control'));
    }
}
