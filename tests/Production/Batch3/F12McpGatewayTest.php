<?php

declare(strict_types=1);

namespace Tests\Production\Batch3;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch3\Controllers\F12McpGatewayController;
use App\Production\Batch3\Repositories\F12McpGatewayRepository;
use App\Production\Batch3\Services\F12McpGatewayService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F12McpGatewayTest extends TestCase
{
    private Capsule $capsule;
    private F12McpGatewayController $controller;
    private TenantResilienceGuard $resilience;
    private string $signingSecret = 'batch3-f12-production-signing-secret-32b!';
    private string $alphaWriteToken = 'inv_f12_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f12_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f12_beta_write_secret_token_003';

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

        $this->capsule->schema()->create('invoise_rj_mcp_tool_invocations_f12', function (Blueprint $table): void {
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
            'id' => 'key_f12_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f12_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f12_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $service = new F12McpGatewayService(new F12McpGatewayRepository(), $this->resilience);
        $this->controller = new F12McpGatewayController(new InvoiseAuthGuard(), $service);
    }

    private function signCapability(string $tenantId, string $toolName, string $riskLevel): string
    {
        return InvoiseCrypto::hmacSha256($tenantId . '|' . $toolName . '|' . $riskLevel, $this->signingSecret);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(
        string $tenantId = 'tenant_alpha',
        string $toolName = 'invoice.fetch',
        string $riskLevel = 'read_only',
        array $overrides = [],
    ): array {
        $base = [
            'tool_name' => $toolName,
            'risk_level' => $riskLevel,
            'capability_token' => $this->signCapability($tenantId, $toolName, $riskLevel),
            'tool_schema' => [
                'properties' => [
                    'invoice_id' => ['type' => 'string', 'minLength' => 3, 'maxLength' => 32],
                    'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100],
                    'tax_rate' => ['type' => 'number', 'min' => 0.0, 'max' => 50.0],
                    'include_archived' => ['type' => 'boolean'],
                    'tags' => ['type' => 'array', 'minItems' => 1, 'maxItems' => 5],
                ],
                'required' => ['invoice_id', 'limit'],
                'additionalProperties' => false,
            ],
            'arguments' => [
                'invoice_id' => 'inv_2026_001',
                'limit' => 25,
                'tax_rate' => 18.5,
                'include_archived' => false,
                'tags' => ['enterprise', 'q4'],
            ],
        ];

        return array_merge($base, $overrides);
    }

    /**
     * @param  array<string, mixed>  $body
     * @param  array<string, string>  $headers
     */
    private function makeRequest(string $method, array $body = [], array $headers = []): Request
    {
        $req = Request::create('/api/v2/invoise_rj/typed-mcp-server-tool-schema-contract', $method, $body);
        foreach ($headers as $k => $v) {
            $req->headers->set($k, $v);
        }

        return $req;
    }

    public function test_full_crud_read_only_execution_idempotency_soft_delete_and_immutable_quota(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f12-crud-001',
        ];

        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(201, $createRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $createRes->headers->get('Cache-Control'));

        $created = json_decode((string) $createRes->getContent(), true);
        self::assertFalse($created['replayed']);
        self::assertSame('executed', $created['data']['status']);
        self::assertSame(F12McpGatewayService::EVENT_TYPE, $created['event']['type']);
        self::assertSame(F12McpGatewayService::CONTRACT_ID, $created['data']['result']['contract']);
        self::assertTrue($created['data']['result']['execution']['executed']);

        // Idempotent replay returns 200 without duplicating quota
        $replayRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $headers));
        self::assertSame(200, $replayRes->getStatusCode());
        $replayed = json_decode((string) $replayRes->getContent(), true);
        self::assertTrue($replayed['replayed']);
        self::assertSame($created['data']['id'], $replayed['data']['id']);

        $recordId = (string) $created['data']['id'];

        // GET list and GET show
        $listRes = $this->controller->index($this->makeRequest('GET', ['limit' => '10'], [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
        ]));
        self::assertSame(200, $listRes->getStatusCode());
        $listBody = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listBody['count']);

        $showRes = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
        ]), $recordId);
        self::assertSame(200, $showRes->getStatusCode());
        self::assertSame($recordId, json_decode((string) $showRes->getContent(), true)['data']['id']);

        // Soft delete preserves immutable quota ledger and blocks resurrection
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $headers), $recordId);
        self::assertSame(200, $delRes->getStatusCode());
        $delBody = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delBody['data']['deleted']);
        self::assertSame(1, $delBody['data']['quota_units_preserved']);

        $ledgerSum = (int) $this->capsule->getConnection()->table('invoise_rj_usage_quota_ledger')
            ->where('tenant_id', 'tenant_alpha')
            ->where('feature_id', 'R20-F12')
            ->sum('units_consumed');
        self::assertSame(1, $ledgerSum);

        // Resurrection attempt via PUT -> 404
        $resurrectRes = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 1,
            'approval_state' => 'rejected',
        ], $headers), $recordId);
        self::assertSame(404, $resurrectRes->getStatusCode());
    }

    public function test_strict_json_schema_validator_rejects_missing_wrong_type_extra_props_and_out_of_range(): void
    {
        $baseHeaders = ['Authorization' => 'Bearer ' . $this->alphaWriteToken];

        // 1. Missing required argument
        $missingReq = $this->validPayload('tenant_alpha', 'invoice.fetch', 'read_only', [
            'arguments' => ['invoice_id' => 'inv_2026_001'],
        ]);
        $res1 = $this->controller->execute($this->makeRequest('POST', $missingReq, array_merge($baseHeaders, [
            'Idempotency-Key' => 'idem-f12-schema-1',
        ])));
        self::assertSame(422, $res1->getStatusCode());
        self::assertStringContainsString('SCHEMA_VALIDATION_FAILED', (string) $res1->getContent());

        // 2. Wrong type (string instead of integer)
        $wrongType = $this->validPayload('tenant_alpha', 'invoice.fetch', 'read_only', [
            'arguments' => ['invoice_id' => 'inv_2026_001', 'limit' => '25'],
        ]);
        $res2 = $this->controller->execute($this->makeRequest('POST', $wrongType, array_merge($baseHeaders, [
            'Idempotency-Key' => 'idem-f12-schema-2',
        ])));
        self::assertSame(422, $res2->getStatusCode());
        self::assertStringContainsString('SCHEMA_VALIDATION_FAILED', (string) $res2->getContent());

        // 3. Unknown extra property when additionalProperties=false
        $extraProp = $this->validPayload('tenant_alpha', 'invoice.fetch', 'read_only', [
            'arguments' => ['invoice_id' => 'inv_2026_001', 'limit' => 10, 'injected_field' => 'evil'],
        ]);
        $res3 = $this->controller->execute($this->makeRequest('POST', $extraProp, array_merge($baseHeaders, [
            'Idempotency-Key' => 'idem-f12-schema-3',
        ])));
        self::assertSame(422, $res3->getStatusCode());
        self::assertStringContainsString('SCHEMA_VALIDATION_FAILED', (string) $res3->getContent());

        // 4. Out-of-range numeric bound (limit > 100)
        $outOfRange = $this->validPayload('tenant_alpha', 'invoice.fetch', 'read_only', [
            'arguments' => ['invoice_id' => 'inv_2026_001', 'limit' => 500],
        ]);
        $res4 = $this->controller->execute($this->makeRequest('POST', $outOfRange, array_merge($baseHeaders, [
            'Idempotency-Key' => 'idem-f12-schema-4',
        ])));
        self::assertSame(422, $res4->getStatusCode());
        self::assertStringContainsString('SCHEMA_VALIDATION_FAILED', (string) $res4->getContent());
    }

    public function test_r22_capability_token_rejects_missing_and_tampered_tokens_with_403(): void
    {
        $headers = ['Authorization' => 'Bearer ' . $this->alphaWriteToken];

        // Missing capability_token
        $missing = $this->validPayload();
        unset($missing['capability_token']);
        $resMissing = $this->controller->execute($this->makeRequest('POST', $missing, array_merge($headers, [
            'Idempotency-Key' => 'idem-f12-cap-missing',
        ])));
        self::assertSame(403, $resMissing->getStatusCode());
        self::assertStringContainsString('INVALID_CAPABILITY_TOKEN', (string) $resMissing->getContent());

        // Tampered capability_token (valid HMAC for read_only, replayed on mutating)
        $tampered = $this->validPayload('tenant_alpha', 'invoice.void', 'mutating', [
            'capability_token' => $this->signCapability('tenant_alpha', 'invoice.void', 'read_only'),
        ]);
        $resTampered = $this->controller->execute($this->makeRequest('POST', $tampered, array_merge($headers, [
            'Idempotency-Key' => 'idem-f12-cap-tampered',
        ])));
        self::assertSame(403, $resTampered->getStatusCode());
        self::assertStringContainsString('INVALID_CAPABILITY_TOKEN', (string) $resTampered->getContent());
    }

    public function test_hitl_approval_state_machine_and_optimistic_locking_transitions(): void
    {
        $headers = [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f12-hitl-mutating',
        ];

        // Mutating tool starts in pending_approval
        $createRes = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', 'invoice.issue', 'mutating'),
            $headers,
        ));
        self::assertSame(201, $createRes->getStatusCode());
        $created = json_decode((string) $createRes->getContent(), true);
        self::assertSame('pending_approval', $created['data']['status']);
        self::assertFalse($created['data']['result']['execution']['executed']);
        $recordId = (string) $created['data']['id'];

        // Transition pending_approval -> approved (version 1 -> 2)
        $approveRes = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 1,
            'approval_state' => 'approved',
            'approver_id' => 'usr_cfo_approver_01',
        ], $headers), $recordId);
        self::assertSame(200, $approveRes->getStatusCode());
        $approved = json_decode((string) $approveRes->getContent(), true);
        self::assertSame('approved', $approved['data']['status']);
        self::assertSame(2, $approved['data']['version']);

        // Stale expected_version -> 409 VERSION_CONFLICT
        $staleRes = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 1,
            'approval_state' => 'executed',
        ], $headers), $recordId);
        self::assertSame(409, $staleRes->getStatusCode());
        self::assertStringContainsString('VERSION_CONFLICT', (string) $staleRes->getContent());

        // Transition approved -> executed (version 2 -> 3)
        $execRes = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 2,
            'approval_state' => 'executed',
        ], $headers), $recordId);
        self::assertSame(200, $execRes->getStatusCode());
        $executed = json_decode((string) $execRes->getContent(), true);
        self::assertSame('executed', $executed['data']['status']);
        self::assertTrue($executed['data']['result']['execution']['executed']);
        self::assertSame(3, $executed['data']['version']);

        // Destructive tool: pending_approval -> rejected, then illegal rejected -> executed (409)
        $destRes = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', 'ledger.purge', 'destructive'),
            [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
                'Idempotency-Key' => 'idem-f12-hitl-destructive',
            ],
        ));
        self::assertSame(201, $destRes->getStatusCode());
        $destId = (string) json_decode((string) $destRes->getContent(), true)['data']['id'];

        $rejectRes = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 1,
            'approval_state' => 'rejected',
            'approver_id' => 'usr_sec_officer_01',
        ], $headers), $destId);
        self::assertSame(200, $rejectRes->getStatusCode());
        self::assertSame('rejected', json_decode((string) $rejectRes->getContent(), true)['data']['status']);

        $illegalRes = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 2,
            'approval_state' => 'executed',
        ], $headers), $destId);
        self::assertSame(409, $illegalRes->getStatusCode());
        self::assertStringContainsString('ILLEGAL_STATE_TRANSITION', (string) $illegalRes->getContent());
    }

    public function test_preapproved_mutating_tool_executes_immediately_when_approver_id_present(): void
    {
        $payload = $this->validPayload('tenant_alpha', 'invoice.credit_note', 'mutating', [
            'approval_state' => 'approved',
            'approver_id' => 'usr_vp_finance_09',
        ]);

        $res = $this->controller->execute($this->makeRequest('POST', $payload, [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f12-preapproved',
        ]));

        self::assertSame(201, $res->getStatusCode());
        $body = json_decode((string) $res->getContent(), true);
        self::assertSame('executed', $body['data']['status']);
        self::assertSame('usr_vp_finance_09', $body['data']['result']['hitl']['approver_id']);
        self::assertTrue($body['data']['result']['execution']['executed']);
    }

    public function test_ses2_degraded_mode_allows_read_only_and_blocks_mutating_and_destructive_with_503(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        // read_only allowed with degraded_fallback_used = true
        $roRes = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', 'invoice.fetch', 'read_only'),
            [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
                'Idempotency-Key' => 'idem-f12-deg-ro',
            ],
        ));
        self::assertSame(201, $roRes->getStatusCode());
        $roBody = json_decode((string) $roRes->getContent(), true);
        self::assertTrue($roBody['data']['degraded_fallback_used']);
        self::assertSame('degraded_read_only_fallback', $roBody['data']['result']['execution']['execution_mode']);

        // mutating blocked with 503 DEGRADED_MUTATION_BLOCKED
        $mutRes = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', 'invoice.issue', 'mutating'),
            [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
                'Idempotency-Key' => 'idem-f12-deg-mut',
            ],
        ));
        self::assertSame(503, $mutRes->getStatusCode());
        self::assertStringContainsString('DEGRADED_MUTATION_BLOCKED', (string) $mutRes->getContent());

        // destructive blocked with 503 DEGRADED_MUTATION_BLOCKED
        $destRes = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_alpha', 'ledger.purge', 'destructive'),
            [
                'Authorization' => 'Bearer ' . $this->alphaWriteToken,
                'Idempotency-Key' => 'idem-f12-deg-dest',
            ],
        ));
        self::assertSame(503, $destRes->getStatusCode());
        self::assertStringContainsString('DEGRADED_MUTATION_BLOCKED', (string) $destRes->getContent());

        // Beta tenant remains healthy (per-tenant isolation)
        $betaRes = $this->controller->execute($this->makeRequest(
            'POST',
            $this->validPayload('tenant_beta', 'invoice.issue', 'mutating'),
            [
                'Authorization' => 'Bearer ' . $this->betaWriteToken,
                'Idempotency-Key' => 'idem-f12-beta-healthy',
            ],
        ));
        self::assertSame(201, $betaRes->getStatusCode());
        self::assertFalse(json_decode((string) $betaRes->getContent(), true)['data']['degraded_fallback_used']);
    }

    public function test_fail_closed_auth_rbac_idor_isolation_rate_limit_and_sse_stream(): void
    {
        // 1. Spoofed headers without valid Bearer token -> 401
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'x-tenant-id' => 'tenant_alpha',
            'x-actor-id' => 'spoofed_admin',
            'x-actor-roles' => 'admin,billing:write',
            'Idempotency-Key' => 'idem-f12-spoof',
        ]));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        // 2. Read-only key cannot write -> 403
        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
            'Idempotency-Key' => 'idem-f12-ro-write',
        ]));
        self::assertSame(403, $forbidden->getStatusCode());

        // 3. Cross-tenant IDOR: beta cannot read alpha's record -> 404
        $createRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f12-idor',
        ]));
        $recordId = (string) json_decode((string) $createRes->getContent(), true)['data']['id'];

        $idorRes = $this->controller->show($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->betaWriteToken,
        ]), $recordId);
        self::assertSame(404, $idorRes->getStatusCode());

        // 4. SSE stream returns text/event-stream with Cache-Control: no-store
        $sseRes = $this->controller->stream($this->makeRequest('GET', [], [
            'Authorization' => 'Bearer ' . $this->alphaReadToken,
        ]), $recordId);
        self::assertSame(200, $sseRes->getStatusCode());
        self::assertSame('text/event-stream', $sseRes->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $sseRes->headers->get('Cache-Control'));
        self::assertStringContainsString('mcp_gateway_progress', (string) $sseRes->getContent());

        // 5. Per-tenant rate limit -> 429
        $tightGuard = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 1);
        $tightCtrl = new F12McpGatewayController(
            new InvoiseAuthGuard(),
            new F12McpGatewayService(new F12McpGatewayRepository(), $tightGuard),
        );
        $first = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f12-rl-1',
        ]));
        self::assertSame(201, $first->getStatusCode());
        $second = $tightCtrl->execute($this->makeRequest('POST', $this->validPayload(), [
            'Authorization' => 'Bearer ' . $this->alphaWriteToken,
            'Idempotency-Key' => 'idem-f12-rl-2',
        ]));
        self::assertSame(429, $second->getStatusCode());
    }
}
