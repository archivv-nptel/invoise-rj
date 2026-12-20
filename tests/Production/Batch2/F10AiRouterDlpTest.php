<?php

declare(strict_types=1);

namespace Tests\Production\Batch2;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Controllers\F10AiRouterDlpController;
use App\Production\Batch2\Repositories\F10AiRouterDlpRepository;
use App\Production\Batch2\Services\F10AiRouterDlpService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F10AiRouterDlpTest extends TestCase
{
    private Capsule $capsule;
    private F10AiRouterDlpController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaWriteToken = 'inv_f10_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f10_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f10_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch2-f10-production-signing-secret-32b!');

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

        $this->capsule->schema()->create('invoise_rj_ai_routing_traces_f10', function (Blueprint $table): void {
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
            'id' => 'key_f10_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha AI Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['ai:write', 'ai:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f10_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha AI Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['ai:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f10_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta AI Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['ai:write', 'ai:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $repo = new F10AiRouterDlpRepository();
        $service = new F10AiRouterDlpService($repo, $this->resilience);
        $this->controller = new F10AiRouterDlpController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @return array<string, mixed>
     */
    private function basePayload(): array
    {
        return [
            'schema_version' => F10AiRouterDlpService::CONTRACT_SCHEMA,
            'prompt' => 'Summarize Q4 invoice reconciliation metrics.',
            'dlp_mode' => 'redact',
            'candidates' => [
                ['model_id' => 'model-dominated', 'cost_per_1k_cents' => 30, 'p95_latency_ms' => 900, 'quality_score' => 0.80],
                ['model_id' => 'model-fast-cheap', 'cost_per_1k_cents' => 5, 'p95_latency_ms' => 150, 'quality_score' => 0.82],
                ['model_id' => 'model-balanced', 'cost_per_1k_cents' => 12, 'p95_latency_ms' => 300, 'quality_score' => 0.92],
                ['model_id' => 'model-premium', 'cost_per_1k_cents' => 45, 'p95_latency_ms' => 700, 'quality_score' => 0.98],
            ],
            'constraints' => [
                'max_cost_per_1k_cents' => 50,
                'max_latency_ms' => 1000,
                'min_quality_score' => 0.75,
            ],
            'weights' => [
                'cost' => 0.30,
                'latency' => 0.20,
                'quality' => 0.50,
            ],
        ];
    }

    public function test_dlp_redact_mode_strips_all_pii_pci_and_secrets_before_persistence(): void
    {
        $rawCard = '4532-0151-1283-0366'; // Valid Luhn
        $rawSsn = '123-45-6789';
        $rawPan = 'ABCDE1234F';
        $rawSk = 'sk-ProjSecretKey1234567890';
        $rawInv = 'inv_live_tok_987654321';
        $rawEmail = 'finance.lead@acme-corp.io';
        $nonLuhnRef = '4532015112830367'; // Invalid Luhn checksum — must NOT be flagged

        $payload = $this->basePayload();
        $payload['prompt'] = "Card {$rawCard}, SSN {$rawSsn}, PAN {$rawPan}, Ref {$nonLuhnRef}";
        $payload['messages'] = [
            ['role' => 'user', 'content' => "Keys {$rawSk} and {$rawInv} for {$rawEmail}"],
        ];

        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-dlp-redact-1');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('R20-F10', $body['feature_id']);
        self::assertSame(F10AiRouterDlpService::EVENT_TYPE, $body['event']['type']);
        self::assertSame(F10AiRouterDlpService::SOURCE, $body['event']['source']);
        self::assertSame(6, $body['data']['result']['dlp']['findings_count']);
        self::assertSame('redacted', $body['data']['result']['dlp']['action_taken']);

        $sanitizedPrompt = (string) $body['data']['payload']['prompt'];
        self::assertStringContainsString('[REDACTED_CREDIT_CARD]', $sanitizedPrompt);
        self::assertStringContainsString('[REDACTED_US_SSN]', $sanitizedPrompt);
        self::assertStringContainsString('[REDACTED_INDIAN_PAN]', $sanitizedPrompt);
        self::assertStringContainsString($nonLuhnRef, $sanitizedPrompt);

        $sanitizedMsg = (string) $body['data']['payload']['messages'][0]['content'];
        self::assertStringContainsString('[REDACTED_API_KEY]', $sanitizedMsg);
        self::assertStringContainsString('[REDACTED_EMAIL]', $sanitizedMsg);

        // Verify raw secrets are NEVER persisted in SQLite DB
        $dbRow = $this->capsule->getConnection()->table('invoise_rj_ai_routing_traces_f10')
            ->where('id', $body['data']['id'])
            ->first();
        self::assertNotNull($dbRow);
        $persistedBlob = (string) $dbRow->payload_json . (string) $dbRow->result_json;
        foreach ([$rawCard, $rawSsn, $rawPan, $rawSk, $rawInv, $rawEmail] as $secret) {
            self::assertStringNotContainsString($secret, $persistedBlob);
        }
    }

    public function test_dlp_block_mode_rejects_sensitive_payload_with_422_and_persists_nothing(): void
    {
        $payload = $this->basePayload();
        $payload['dlp_mode'] = 'block';
        $payload['prompt'] = 'Please charge card 4532 0151 1283 0366 using key sk-SecretBearerToken999999';

        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-dlp-block-1');

        $resp = $this->controller->execute($req);
        self::assertSame(422, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('DLP_POLICY_VIOLATION', $body['error']['code']);
        self::assertContains('CREDIT_CARD', $body['error']['details']['finding_types']);
        self::assertContains('API_KEY', $body['error']['details']['finding_types']);

        $count = $this->capsule->getConnection()->table('invoise_rj_ai_routing_traces_f10')->count();
        self::assertSame(0, $count);
    }

    public function test_pareto_frontier_eliminates_dominated_models_and_ranks_deterministically(): void
    {
        $payload = $this->basePayload();
        // Emphasize quality strongly so model-balanced or model-premium wins; model-dominated MUST be excluded from frontier
        $payload['weights'] = ['cost' => 0.10, 'latency' => 0.10, 'quality' => 0.80];

        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-pareto-1');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $frontierIds = array_map(
            static fn (array $m): string => (string) $m['model_id'],
            $body['data']['result']['pareto_frontier'],
        );

        self::assertNotContains('model-dominated', $frontierIds);
        self::assertCount(3, $frontierIds);
        self::assertSame('model-premium', $body['data']['result']['selected_model']['model_id']);
        self::assertSame('pareto_weighted_utility', $body['data']['result']['routing_mode']);

        // Flip weights to favor cost + latency heavily -> model-fast-cheap wins deterministically
        $payload['weights'] = ['cost' => 0.55, 'latency' => 0.40, 'quality' => 0.05];
        $req2 = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req2->headers->set('Idempotency-Key', 'idem-f10-pareto-2');

        $resp2 = $this->controller->execute($req2);
        self::assertSame(201, $resp2->getStatusCode());
        $body2 = json_decode((string) $resp2->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('model-fast-cheap', $body2['data']['result']['selected_model']['model_id']);
    }

    public function test_rejects_with_422_when_no_candidate_satisfies_constraints(): void
    {
        $payload = $this->basePayload();
        $payload['constraints'] = [
            'max_cost_per_1k_cents' => 2,
            'max_latency_ms' => 100,
            'min_quality_score' => 0.99,
        ];

        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-no-eligible');

        $resp = $this->controller->execute($req);
        self::assertSame(422, $resp->getStatusCode());
        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('NO_ELIGIBLE_MODELS', $body['error']['code']);
    }

    public function test_rejects_invalid_own04_contract_schema_version_with_422(): void
    {
        $payload = $this->basePayload();
        $payload['schema_version'] = 'contracts.ai.router.legacy.v0';

        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-bad-schema');

        $resp = $this->controller->execute($req);
        self::assertSame(422, $resp->getStatusCode());
        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CONTRACT_SCHEMA_VIOLATION', $body['error']['code']);
    }

    public function test_degraded_tenant_routes_to_sovereign_fallback_and_still_enforces_dlp(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        // 1. Degraded + redact mode -> routes to local-sovereign-lite AND still redacts SSN
        $payload = $this->basePayload();
        $payload['prompt'] = 'Degraded check for SSN 987-65-4321';
        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-deg-redact');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($body['data']['degraded_fallback_used']);
        self::assertSame('completed_degraded', $body['data']['status']);
        self::assertSame(F10AiRouterDlpService::SOVEREIGN_FALLBACK_MODEL, $body['data']['result']['selected_model']['model_id']);
        self::assertStringContainsString('[REDACTED_US_SSN]', (string) $body['data']['payload']['prompt']);
        self::assertStringNotContainsString('987-65-4321', (string) $body['data']['payload']['prompt']);

        // 2. Degraded + block mode -> STILL blocks sensitive data with 422 (never bypasses DLP!)
        $blockPayload = $this->basePayload();
        $blockPayload['dlp_mode'] = 'block';
        $blockPayload['prompt'] = 'Degraded check for Indian PAN ABCDE9999Z';
        $blockReq = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $blockPayload);
        $blockReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $blockReq->headers->set('Idempotency-Key', 'idem-f10-deg-block');

        $blockResp = $this->controller->execute($blockReq);
        self::assertSame(422, $blockResp->getStatusCode());
        $blockBody = json_decode((string) $blockResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('DLP_POLICY_VIOLATION', $blockBody['error']['code']);

        // 3. Per-tenant isolation: tenant_beta is NOT degraded
        $betaReq = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $this->basePayload());
        $betaReq->headers->set('X-API-TOKEN', $this->betaWriteToken);
        $betaReq->headers->set('Idempotency-Key', 'idem-f10-beta-healthy');
        $betaResp = $this->controller->execute($betaReq);
        self::assertSame(201, $betaResp->getStatusCode());
        $betaBody = json_decode((string) $betaResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($betaBody['data']['degraded_fallback_used']);
        self::assertNotSame(F10AiRouterDlpService::SOVEREIGN_FALLBACK_MODEL, $betaBody['data']['result']['selected_model']['model_id']);
    }

    public function test_full_crud_idempotency_optimistic_locking_and_immutable_quota_ledger(): void
    {
        $payload = $this->basePayload();
        $req = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $payload);
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f10-crud-1');

        // Create (201)
        $createResp = $this->controller->execute($req);
        self::assertSame(201, $createResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createResp->headers->get('Cache-Control'));
        $createBody = json_decode((string) $createResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($createBody['replayed']);
        self::assertSame(1, $createBody['quota_units_consumed']);
        $recordId = (string) $createBody['data']['id'];

        // Idempotent replay (200) does not double-charge quota
        $replayResp = $this->controller->execute($req);
        self::assertSame(200, $replayResp->getStatusCode());
        $replayBody = json_decode((string) $replayResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($replayBody['replayed']);
        self::assertSame($recordId, $replayBody['data']['id']);
        self::assertSame(1, $replayBody['quota_units_consumed']);

        // List (GET) & Show (GET) with read-only token
        $listReq = Request::create(F10AiRouterDlpService::SOURCE, 'GET', ['limit' => '10']);
        $listReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $listResp = $this->controller->index($listReq);
        self::assertSame(200, $listResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listResp->headers->get('Cache-Control'));
        $listBody = json_decode((string) $listResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertCount(1, $listBody['data']);

        $showReq = Request::create(F10AiRouterDlpService::SOURCE . '/' . $recordId, 'GET');
        $showReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $showResp = $this->controller->show($showReq, $recordId);
        self::assertSame(200, $showResp->getStatusCode());

        // Cross-tenant show returns 404
        $betaShowReq = Request::create(F10AiRouterDlpService::SOURCE . '/' . $recordId, 'GET');
        $betaShowReq->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->show($betaShowReq, $recordId)->getStatusCode());

        // Update with expected_version=1 succeeds (version -> 2)
        $updPayload = $this->basePayload();
        $updPayload['expected_version'] = 1;
        $updPayload['prompt'] = 'Updated prompt with email ops@example.com';
        $updReq = Request::create(F10AiRouterDlpService::SOURCE . '/' . $recordId, 'PUT', $updPayload);
        $updReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);

        $updResp = $this->controller->update($updReq, $recordId);
        self::assertSame(200, $updResp->getStatusCode());
        $updBody = json_decode((string) $updResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $updBody['data']['version']);
        self::assertStringContainsString('[REDACTED_EMAIL]', (string) $updBody['data']['payload']['prompt']);

        // Stale expected_version=1 fails closed with 409 VERSION_CONFLICT
        $conflictResp = $this->controller->update($updReq, $recordId);
        self::assertSame(409, $conflictResp->getStatusCode());
        $conflictBody = json_decode((string) $conflictResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('VERSION_CONFLICT', $conflictBody['error']['code']);

        // Soft-delete trace only — quota ledger remains immutable (still 1)
        $delReq = Request::create(F10AiRouterDlpService::SOURCE . '/' . $recordId, 'DELETE');
        $delReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $delResp = $this->controller->destroy($delReq, $recordId);
        self::assertSame(200, $delResp->getStatusCode());
        $delBody = json_decode((string) $delResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($delBody['deleted']);
        self::assertSame(1, $delBody['quota_units_consumed']);

        // Soft-deleted record cannot be fetched or resurrected via update (404)
        self::assertSame(404, $this->controller->show($showReq, $recordId)->getStatusCode());
        $resurrectPayload = $this->basePayload();
        $resurrectPayload['expected_version'] = 2;
        $resurrectReq = Request::create(F10AiRouterDlpService::SOURCE . '/' . $recordId, 'PUT', $resurrectPayload);
        $resurrectReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(404, $this->controller->update($resurrectReq, $recordId)->getStatusCode());
    }

    public function test_fail_closed_auth_401_403_and_rate_limit_429(): void
    {
        // 401 on missing/spoofed credentials
        $spoofed = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $this->basePayload());
        $spoofed->headers->set('X-Tenant-Id', 'tenant_alpha');
        $spoofed->headers->set('X-Actor-Roles', 'admin');
        $resp401 = $this->controller->execute($spoofed);
        self::assertSame(401, $resp401->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp401->headers->get('Cache-Control'));

        // 403 on read-only role attempting write
        $forbidden = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $this->basePayload());
        $forbidden->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $resp403 = $this->controller->execute($forbidden);
        self::assertSame(403, $resp403->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp403->headers->get('Cache-Control'));

        // 403 on cross-tenant header mismatch
        $crossTenant = Request::create(F10AiRouterDlpService::SOURCE, 'GET');
        $crossTenant->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $crossTenant->headers->set('X-Tenant-Id', 'tenant_beta');
        self::assertSame(403, $this->controller->index($crossTenant)->getStatusCode());

        // 429 per-tenant rate limit enforcement
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightController = new F10AiRouterDlpController(
            new InvoiseAuthGuard(),
            new F10AiRouterDlpService(new F10AiRouterDlpRepository(), $tightGuard),
        );

        $r1 = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $this->basePayload());
        $r1->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r1->headers->set('Idempotency-Key', 'idem-f10-rl-1');
        self::assertSame(201, $tightController->execute($r1)->getStatusCode());

        $r2 = Request::create(F10AiRouterDlpService::SOURCE, 'POST', $this->basePayload());
        $r2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r2->headers->set('Idempotency-Key', 'idem-f10-rl-2');
        $resp429 = $tightController->execute($r2);
        self::assertSame(429, $resp429->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp429->headers->get('Cache-Control'));
    }
}
