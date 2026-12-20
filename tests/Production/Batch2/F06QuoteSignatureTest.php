<?php

declare(strict_types=1);

namespace Tests\Production\Batch2;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Controllers\F06QuoteSignatureController;
use App\Production\Batch2\Repositories\F06QuoteSignatureRepository;
use App\Production\Batch2\Services\F06QuoteSignatureService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F06QuoteSignatureTest extends TestCase
{
    private Capsule $capsule;
    private F06QuoteSignatureController $controller;
    private TenantResilienceGuard $resilience;
    private string $signingSecret = 'batch2-f06-production-signing-secret-32b!';
    private string $alphaWriteToken = 'inv_f06_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f06_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f06_beta_write_secret_token_003';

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

        $this->capsule->schema()->create('invoise_rj_core_f06_state_f06', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 64);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('invoiced');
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
            'id' => 'key_f06_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f06_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f06_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $service = new F06QuoteSignatureService(new F06QuoteSignatureRepository(), $this->resilience);
        $this->controller = new F06QuoteSignatureController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(string $tenantId = 'tenant_alpha', array $overrides = []): array
    {
        $quoteId = (string) ($overrides['quote_id'] ?? 'qt_2026_101');
        $envelopeId = 'env_r33_901';
        $signerEmail = 'cfo@acme.test';
        $sig = InvoiseCrypto::hmacSha256(
            $tenantId . '|' . $quoteId . '|' . $envelopeId . '|' . $signerEmail,
            $this->signingSecret,
        );

        return array_merge([
            'quote_id' => $quoteId,
            'client_id' => 'cli_acme_01',
            'currency' => 'USD',
            'line_items' => [
                ['sku' => 'ENT-SEAT', 'quantity' => 10, 'unit_price_cents' => 4500],
                ['sku' => 'SUPPORT', 'quantity' => 1, 'unit_price_cents' => 5000],
            ],
            'r33_signature' => [
                'signer_email' => $signerEmail,
                'envelope_id' => $envelopeId,
                'signature_hmac' => $sig,
                'signed_at' => '2026-12-18T12:00:00Z',
            ],
            'estimated_memory_mb' => 64,
            'lexical_ranks' => ['doc_1', 'doc_2', 'doc_secret'],
            'vector_ranks' => ['doc_2', 'doc_1', 'doc_secret'],
            'r22_allowed_doc_ids' => ['doc_1', 'doc_2'],
            'pushdown_predicates' => ['region' => 'us-east'],
        ], $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, array $body = [], array $headers = []): Request
    {
        $req = Request::create('/api/v2/invoise_rj/quote-to-r33-signature-to-invoice', $method, $body);
        foreach ($headers as $k => $v) {
            $req->headers->set($k, $v);
        }

        return $req;
    }

    public function test_full_crud_rrf_r22_bitmap_idempotency_optimistic_lock_and_immutable_quota(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f06-001',
        ];

        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(201, $createRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createRes->headers->get('Cache-Control'));

        $created = json_decode((string) $createRes->getContent(), true);
        self::assertFalse($created['replayed']);
        self::assertSame(50000, $created['data']['result']['invoice']['total_cents']);
        self::assertSame(F06QuoteSignatureService::EVENT_TYPE, $created['event']['type']);

        // Verify R22 pre-filter bitmap excluded unauthorized 'doc_secret'
        $fusedIds = array_column($created['data']['result']['query_plan']['fused_documents'], 'doc_id');
        self::assertNotContains('doc_secret', $fusedIds);
        self::assertContains('doc_1', $fusedIds);
        self::assertContains('doc_2', $fusedIds);

        // Idempotent replay returns 200 without duplicating quota
        $replayRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(200, $replayRes->getStatusCode());
        $replayed = json_decode((string) $replayRes->getContent(), true);
        self::assertTrue($replayed['replayed']);
        self::assertSame($created['data']['id'], $replayed['data']['id']);

        $recordId = (string) $created['data']['id'];

        // Optimistic lock update (valid version 1 -> 2)
        $updatePayload = $this->validPayload('tenant_alpha', ['expected_version' => 1, 'estimated_memory_mb' => 600]);
        $updateRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(200, $updateRes->getStatusCode());
        $updated = json_decode((string) $updateRes->getContent(), true);
        self::assertSame(2, $updated['data']['version']);
        self::assertTrue($updated['data']['result']['query_plan']['spill_to_disk_activated']);

        // Stale expected_version -> 409 VERSION_CONFLICT
        $staleRes = $this->controller->update($this->makeRequest('PUT', $updatePayload, $headers), $recordId);
        self::assertSame(409, $staleRes->getStatusCode());

        // SSE stream returns text/event-stream with Cache-Control: no-store
        $sseRes = $this->controller->stream($this->makeRequest('GET', [], ['Authorization' => 'Bearer ' . $this->alphaReadToken]), $recordId);
        self::assertSame(200, $sseRes->getStatusCode());
        self::assertSame('text/event-stream', $sseRes->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $sseRes->headers->get('Cache-Control'));
        self::assertStringContainsString('quote_signature_progress', (string) $sseRes->getContent());

        // Soft delete preserves immutable quota ledger and blocks resurrection
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $headers), $recordId);
        self::assertSame(200, $delRes->getStatusCode());
        $ledgerSum = (int) $this->capsule->getConnection()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant_alpha')
            ->sum('units_consumed');
        self::assertSame(2, $ledgerSum);

        $resurrectPayload = $this->validPayload('tenant_alpha', ['expected_version' => 2]);
        $resurrectRes = $this->controller->update($this->makeRequest('PUT', $resurrectPayload, $headers), $recordId);
        self::assertSame(404, $resurrectRes->getStatusCode());
    }

    public function test_rejects_tampered_r33_signature_hmac_with_403(): void
    {
        $payload = $this->validPayload();
        $payload['r33_signature']['signature_hmac'] = str_repeat('a', 64);

        $res = $this->controller->execute($this->makeRequest('POST', $payload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f06-bad-sig',
        ]));

        self::assertSame(403, $res->getStatusCode());
        self::assertStringContainsString('INVALID_R33_SIGNATURE_HMAC', (string) $res->getContent());
    }

    public function test_enforces_fail_closed_auth_rbac_and_cross_tenant_idor_isolation(): void
    {
        // Spoofed raw headers without valid token -> 401
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'x-tenant-id' => 'tenant_alpha',
            'x-actor-id' => 'spoofed_admin',
            'x-actor-roles' => 'admin,billing:write',
            'Idempotency-Key' => 'idem-f06-spoof',
        ]));
        self::assertSame(401, $unauth->getStatusCode());

        // Read-only key cannot write -> 403
        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
            'Idempotency-Key' => 'idem-f06-ro',
        ]));
        self::assertSame(403, $forbidden->getStatusCode());

        // Cross-tenant IDOR: beta cannot read alpha's record -> 404
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f06-idor',
        ]));
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
        ]), $recordId);
        self::assertSame(404, $idorRes->getStatusCode());
    }

    public function test_degraded_fallback_and_per_tenant_rate_limiting(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f06-degraded',
        ]));
        self::assertSame(201, $res->getStatusCode());
        $body = json_decode((string) $res->getContent(), true);
        self::assertTrue($body['data']['degraded_fallback_used']);
        self::assertSame('lexical_fallback_pushdown', $body['data']['result']['query_plan']['strategy']);

        // Beta tenant remains healthy (per-tenant isolation)
        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload('tenant_beta'), [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
            'Idempotency-Key' => 'idem-f06-beta-healthy',
        ]));
        self::assertSame(201, $betaRes->getStatusCode());
        self::assertFalse(json_decode((string) $betaRes->getContent(), true)['data']['degraded_fallback_used']);

        // Rate limit 429
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightCtrl = new F06QuoteSignatureController(
            new InvoiseAuthGuard(),
            new F06QuoteSignatureService(new F06QuoteSignatureRepository(), $tightGuard),
        );
        $first = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f06-rl-1',
        ]));
        self::assertSame(201, $first->getStatusCode());
        $second = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f06-rl-2',
        ]));
        self::assertSame(429, $second->getStatusCode());
    }
}
