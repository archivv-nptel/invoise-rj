<?php

declare(strict_types=1);

namespace Tests\Production\Batch1;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Controllers\F05ClientPaymentPortalController;
use App\Production\Batch1\Repositories\F05ClientPaymentPortalRepository;
use App\Production\Batch1\Services\F05ClientPaymentPortalService;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class F05ClientPaymentPortalTest extends TestCase
{
    private const SIGNING_SECRET = 'invoise-r20-f05-test-signing-secret-2026-hmac-aes256';

    private const TOKEN_ALPHA_WRITE = 'tok_alpha_write_r20_f05_9f8e7d6c';

    private const TOKEN_ALPHA_READ = 'tok_alpha_read_r20_f05_1a2b3c4d';

    private const TOKEN_ALPHA_FORBIDDEN = 'tok_alpha_none_r20_f05_5e6f7a8b';

    private const TOKEN_BETA_WRITE = 'tok_beta_write_r20_f05_3c4d5e6f';

    private Capsule $capsule;

    private F05ClientPaymentPortalRepository $repository;

    private TenantResilienceGuard $resilienceGuard;

    private F05ClientPaymentPortalService $service;

    private F05ClientPaymentPortalController $controller;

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

        $this->createSchema();
        $this->seedApiKeys();

        $this->repository = new F05ClientPaymentPortalRepository();
        $this->resilienceGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 120,
        );
        $this->service = new F05ClientPaymentPortalService($this->repository, $this->resilienceGuard);
        $this->controller = new F05ClientPaymentPortalController(new InvoiseAuthGuard(), $this->service);
    }

    public function testDagPolicyEvaluationAndCyclicGraphRejection(): void
    {
        $validPayload = [
            'client_id' => 'cli_acme_001',
            'portal_name' => 'Acme Enterprise Payment Portal',
            'currency' => 'USD',
            'max_payment_amount_cents' => 2500000,
            'allowed_methods' => ['card', 'ach', 'wire'],
            'policy_graph' => [
                'authenticate_client' => ['verify_invoice', 'check_velocity'],
                'verify_invoice' => ['authorize_payment'],
                'check_velocity' => ['authorize_payment'],
                'authorize_payment' => ['settle'],
                'settle' => [],
            ],
        ];

        $createReq = $this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: $validPayload,
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-dag-valid-001',
            ],
        );

        $response = $this->controller->execute($createReq);
        self::assertSame(201, $response->getStatusCode());
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        /** @var array<string, mixed> $body */
        $body = json_decode((string) $response->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('com.meridian.r20.client_self_service_payment_portals.v1', $body['event_type']);
        self::assertFalse($body['idempotent_replay']);
        self::assertIsInt($body['latency_ms']);
        self::assertGreaterThanOrEqual(0, $body['latency_ms']);

        $data = $body['data'];
        $result = $data['result'];
        self::assertTrue($result['policy_evaluation']['acyclic_verified']);
        self::assertSame('ALLOW', $result['policy_evaluation']['policy_decision']);
        self::assertSame(5, $result['policy_evaluation']['node_count']);
        self::assertSame(5, $result['policy_evaluation']['edge_count']);
        self::assertSame('authenticate_client', $result['policy_evaluation']['topological_order'][0]);
        self::assertSame('settle', $result['policy_evaluation']['topological_order'][4]);

        // Verify CloudEvents 1.0 envelope
        $cloudEvent = $result['cloud_event'];
        self::assertSame('1.0', $cloudEvent['specversion']);
        self::assertSame('com.meridian.r20.client_self_service_payment_portals.v1', $cloudEvent['type']);
        self::assertSame('tenant_alpha', $cloudEvent['tenantid']);
        self::assertNotEmpty($cloudEvent['signature_sha256']);

        // Cyclic graph must be rejected with 400 CYCLIC_GRAPH_REJECTED
        $cyclicPayload = $validPayload;
        $cyclicPayload['policy_graph'] = [
            'rule_a' => ['rule_b'],
            'rule_b' => ['rule_c'],
            'rule_c' => ['rule_a'],
        ];

        $cyclicReq = $this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: $cyclicPayload,
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-dag-cyclic-001',
            ],
        );

        $cyclicResponse = $this->controller->execute($cyclicReq);
        self::assertSame(400, $cyclicResponse->getStatusCode());

        /** @var array<string, mixed> $cyclicBody */
        $cyclicBody = json_decode((string) $cyclicResponse->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CYCLIC_GRAPH_REJECTED', $cyclicBody['error']['code']);
    }

    public function testAes256GcmTokenVaultingNeverLeaksPlaintextAndBindsTenantAad(): void
    {
        $secretToken = 'pm_live_ultra_secret_card_9988776655';
        $secondaryToken = 'ach_live_routing_secret_11223344';

        $req = $this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: [
                'client_id' => 'cli_vault_001',
                'portal_name' => 'Vaulted Token Portal',
                'payment_method_token' => $secretToken,
                'payment_method_tokens' => [$secondaryToken],
            ],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-vault-001',
            ],
        );

        $response = $this->controller->execute($req);
        self::assertSame(201, $response->getStatusCode());

        $rawResponse = (string) $response->getContent();
        self::assertStringNotContainsString($secretToken, $rawResponse);
        self::assertStringNotContainsString($secondaryToken, $rawResponse);

        /** @var array<string, mixed> $body */
        $body = json_decode($rawResponse, true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $body['data']['id'];
        $vaulted = $body['data']['result']['vaulted_payment_methods'];
        self::assertCount(2, $vaulted);
        self::assertSame('AES-256-GCM', $vaulted[0]['algorithm']);
        self::assertTrue($vaulted[0]['aad_tenant_bound']);

        // Verify raw DB storage has zero plaintext leakage
        $rawRow = $this->capsule->getConnection()
            ->table('invoise_rj_core_f05_state_f05')
            ->where('id', $recordId)
            ->first();
        self::assertNotNull($rawRow);
        self::assertStringNotContainsString($secretToken, (string) $rawRow->payload_json);
        self::assertStringNotContainsString($secretToken, (string) $rawRow->result_json);
        self::assertStringNotContainsString($secondaryToken, (string) $rawRow->payload_json);

        // Verify AES-256-GCM decryption succeeds with matching tenant_id AAD
        $decryptedPrimary = InvoiseCrypto::decryptAes256Gcm(
            (string) $vaulted[0]['encrypted_envelope'],
            self::SIGNING_SECRET,
            'tenant_alpha',
        );
        self::assertSame($secretToken, $decryptedPrimary);

        $decryptedSecondary = InvoiseCrypto::decryptAes256Gcm(
            (string) $vaulted[1]['encrypted_envelope'],
            self::SIGNING_SECRET,
            'tenant_alpha',
        );
        self::assertSame($secondaryToken, $decryptedSecondary);

        // Verify decryption fails when bound to wrong tenant AAD
        $this->expectException(RuntimeException::class);
        InvoiseCrypto::decryptAes256Gcm(
            (string) $vaulted[0]['encrypted_envelope'],
            self::SIGNING_SECRET,
            'tenant_beta',
        );
    }

    public function testTamperEvidentAuditChainAcrossStateTransitions(): void
    {
        $createReq = $this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: [
                'client_id' => 'cli_chain_001',
                'portal_name' => 'Audit Chain Portal',
                'payment_method_token' => 'pm_chain_secret_001',
            ],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-chain-001',
            ],
        );

        $createRes = $this->controller->execute($createReq);
        self::assertSame(201, $createRes->getStatusCode());

        /** @var array<string, mixed> $createBody */
        $createBody = json_decode((string) $createRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $v1Record = $createBody['data'];
        $v1Chain = $v1Record['result']['audit_chain'];
        self::assertSame(F05ClientPaymentPortalService::GENESIS_CHAIN_HASH, $v1Chain['previous_chain_hash']);
        self::assertSame(1, $v1Chain['sequence']);
        self::assertTrue($this->service->verifyRecordAuditChain($v1Record, F05ClientPaymentPortalService::GENESIS_CHAIN_HASH));

        // Update v1 -> v2 and verify chain linkage
        $updateReq = $this->makeRequest(
            method: 'PUT',
            uri: '/api/v1/r20/f05/portals/' . $v1Record['id'],
            payload: [
                'expected_version' => 1,
                'portal_name' => 'Audit Chain Portal v2',
                'max_payment_amount_cents' => 5000000,
            ],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
            ],
        );

        $updateRes = $this->controller->update($updateReq, (string) $v1Record['id']);
        self::assertSame(200, $updateRes->getStatusCode());

        /** @var array<string, mixed> $updateBody */
        $updateBody = json_decode((string) $updateRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $v2Record = $updateBody['data'];
        $v2Chain = $v2Record['result']['audit_chain'];
        self::assertSame($v1Chain['chain_hash'], $v2Chain['previous_chain_hash']);
        self::assertNotSame($v1Chain['chain_hash'], $v2Chain['chain_hash']);
        self::assertSame(2, $v2Chain['sequence']);
        self::assertTrue($this->service->verifyRecordAuditChain($v2Record, (string) $v1Chain['chain_hash']));

        // Tampering with status invalidates audit chain verification
        $tampered = $v2Record;
        $tampered['status'] = 'tampered_status';
        self::assertFalse($this->service->verifyRecordAuditChain($tampered, (string) $v1Chain['chain_hash']));
    }

    public function testIdempotencyReplayReturns200WithoutDuplicateQuotaCharge(): void
    {
        $payload = [
            'client_id' => 'cli_idem_001',
            'portal_name' => 'Idempotent Portal',
        ];

        $req1 = $this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: $payload,
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-replay-001',
            ],
        );
        $res1 = $this->controller->execute($req1);
        self::assertSame(201, $res1->getStatusCode());

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $req2 = $this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: $payload,
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-replay-001',
            ],
        );
        $res2 = $this->controller->execute($req2);
        self::assertSame(200, $res2->getStatusCode());

        /** @var array<string, mixed> $body2 */
        $body2 = json_decode((string) $res2->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($body2['idempotent_replay']);
        self::assertSame($body1['data']['id'], $body2['data']['id']);
        self::assertSame(1, $this->service->getConsumedQuotaUnits('tenant_alpha'));
    }

    public function testOptimisticLockingRejectsStaleVersionWith409(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: ['client_id' => 'cli_lock_001'],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-lock-001',
            ],
        ));
        /** @var array<string, mixed> $createBody */
        $createBody = json_decode((string) $createRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $portalId = (string) $createBody['data']['id'];

        $okUpdate = $this->controller->update($this->makeRequest(
            method: 'PUT',
            uri: '/api/v1/r20/f05/portals/' . $portalId,
            payload: ['expected_version' => 1, 'portal_name' => 'Updated v2'],
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_WRITE],
        ), $portalId);
        self::assertSame(200, $okUpdate->getStatusCode());

        $staleUpdate = $this->controller->update($this->makeRequest(
            method: 'PUT',
            uri: '/api/v1/r20/f05/portals/' . $portalId,
            payload: ['expected_version' => 1, 'portal_name' => 'Stale Overwrite'],
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_WRITE],
        ), $portalId);
        self::assertSame(409, $staleUpdate->getStatusCode());

        /** @var array<string, mixed> $staleBody */
        $staleBody = json_decode((string) $staleUpdate->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('VERSION_CONFLICT', $staleBody['error']['code']);
    }

    public function testSoftDeletePreservesImmutableQuotaAndPreventsResurrection(): void
    {
        $createRes = $this->controller->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: ['client_id' => 'cli_delete_001'],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-f05-delete-001',
            ],
        ));
        /** @var array<string, mixed> $createBody */
        $createBody = json_decode((string) $createRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $portalId = (string) $createBody['data']['id'];
        self::assertSame(1, $this->service->getConsumedQuotaUnits('tenant_alpha'));

        $deleteRes = $this->controller->destroy($this->makeRequest(
            method: 'DELETE',
            uri: '/api/v1/r20/f05/portals/' . $portalId,
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_WRITE],
        ), $portalId);
        self::assertSame(200, $deleteRes->getStatusCode());

        /** @var array<string, mixed> $deleteBody */
        $deleteBody = json_decode((string) $deleteRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($deleteBody['deleted']);
        self::assertFalse($deleteBody['quota_refunded']);
        self::assertSame(1, $deleteBody['consumed_quota_units']);
        self::assertSame(1, $this->service->getConsumedQuotaUnits('tenant_alpha'));

        // Show after soft-delete returns 404
        $showRes = $this->controller->show($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals/' . $portalId,
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_READ],
        ), $portalId);
        self::assertSame(404, $showRes->getStatusCode());

        // Anti-resurrection: update after soft-delete returns 404
        $resurrectRes = $this->controller->update($this->makeRequest(
            method: 'PUT',
            uri: '/api/v1/r20/f05/portals/' . $portalId,
            payload: ['expected_version' => 1, 'portal_name' => 'Attempted Resurrection'],
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_WRITE],
        ), $portalId);
        self::assertSame(404, $resurrectRes->getStatusCode());
    }

    public function testUnauthenticatedAndSpoofedHeadersFailClosedWith401(): void
    {
        $unauthRes = $this->controller->index($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals',
        ));
        self::assertSame(401, $unauthRes->getStatusCode());

        $spoofedRes = $this->controller->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: ['client_id' => 'cli_spoof'],
            headers: [
                'X-Tenant-Id' => 'tenant_alpha',
                'X-Actor-Id' => 'spoofed_admin',
                'X-Actor-Roles' => 'admin',
                'Idempotency-Key' => 'idem-spoof-001',
            ],
        ));
        self::assertSame(401, $spoofedRes->getStatusCode());
    }

    public function testCrossTenantAccessAndForbiddenRolesFailClosedWith403(): void
    {
        // Cross-tenant header mismatch -> 403
        $crossHeaderRes = $this->controller->index($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals',
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_READ,
                'X-Tenant-Id' => 'tenant_beta',
            ],
        ));
        self::assertSame(403, $crossHeaderRes->getStatusCode());

        // Cross-tenant body tenant_id mismatch -> 403
        $crossBodyRes = $this->controller->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: [
                'tenant_id' => 'tenant_beta',
                'client_id' => 'cli_cross',
            ],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-cross-body-001',
            ],
        ));
        self::assertSame(403, $crossBodyRes->getStatusCode());

        // Read-only role cannot mutate -> 403
        $readOnlyWriteRes = $this->controller->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: ['client_id' => 'cli_ro'],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_READ,
                'Idempotency-Key' => 'idem-ro-001',
            ],
        ));
        self::assertSame(403, $readOnlyWriteRes->getStatusCode());

        // Read-only role can read -> 200
        $readOnlyIndexRes = $this->controller->index($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals',
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_READ],
        ));
        self::assertSame(200, $readOnlyIndexRes->getStatusCode());

        // Unrelated role cannot read -> 403
        $forbiddenReadRes = $this->controller->index($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals',
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_FORBIDDEN],
        ));
        self::assertSame(403, $forbiddenReadRes->getStatusCode());
    }

    public function testPerTenantRateLimiting429AndIsolatedDegradedFallback(): void
    {
        $strictGuard = new TenantResilienceGuard(
            circuitThreshold: 5,
            circuitWindowSeconds: 30,
            rateLimitPerMinute: 2,
        );
        $strictService = new F05ClientPaymentPortalService($this->repository, $strictGuard);
        $strictController = new F05ClientPaymentPortalController(new InvoiseAuthGuard(), $strictService);

        $strictService->setTenantDegraded('tenant_alpha', true);

        $res1 = $strictController->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: [
                'client_id' => 'cli_deg_1',
                'allowed_methods' => ['card', 'wire'],
            ],
            headers: [
                'X-API-TOKEN' => self::TOKEN_ALPHA_WRITE,
                'Idempotency-Key' => 'idem-rl-1',
            ],
        ));
        self::assertSame(201, $res1->getStatusCode());

        /** @var array<string, mixed> $body1 */
        $body1 = json_decode((string) $res1->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($body1['data']['degraded_fallback_used']);
        self::assertSame('degraded_active', $body1['data']['status']);
        self::assertSame('RESTRICTED_DEGRADED', $body1['data']['result']['policy_evaluation']['policy_decision']);
        self::assertSame(['card'], $body1['data']['result']['policy_evaluation']['effective_allowed_methods']);

        $res2 = $strictController->index($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals',
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_READ],
        ));
        self::assertSame(200, $res2->getStatusCode());

        // 3rd request for tenant_alpha exceeds token bucket -> 429 RATE_LIMITED
        $res3 = $strictController->index($this->makeRequest(
            method: 'GET',
            uri: '/api/v1/r20/f05/portals',
            headers: ['X-API-TOKEN' => self::TOKEN_ALPHA_READ],
        ));
        self::assertSame(429, $res3->getStatusCode());

        /** @var array<string, mixed> $body3 */
        $body3 = json_decode((string) $res3->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('RATE_LIMITED', $body3['error']['code']);
        self::assertTrue($body3['error']['retryable']);

        // tenant_beta remains unaffected (neither rate-limited nor degraded)
        $betaRes = $strictController->execute($this->makeRequest(
            method: 'POST',
            uri: '/api/v1/r20/f05/portals',
            payload: ['client_id' => 'cli_beta_1'],
            headers: [
                'X-API-TOKEN' => self::TOKEN_BETA_WRITE,
                'Idempotency-Key' => 'idem-beta-1',
            ],
        ));
        self::assertSame(201, $betaRes->getStatusCode());

        /** @var array<string, mixed> $betaBody */
        $betaBody = json_decode((string) $betaRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($betaBody['data']['degraded_fallback_used']);
        self::assertSame('active', $betaBody['data']['status']);
    }

    /**
     * @param  array<string, mixed>  $payload
     * @param  array<string, string>  $headers
     */
    private function makeRequest(
        string $method,
        string $uri,
        array $payload = [],
        array $headers = [],
    ): Request {
        $request = Request::create($uri, $method, $payload);
        foreach ($headers as $name => $value) {
            $request->headers->set($name, $value);
        }

        return $request;
    }

    private function createSchema(): void
    {
        $schema = $this->capsule->schema();

        $schema->create('invoise_api_keys', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('actor_id');
            $table->string('key_name')->nullable();
            $table->string('token_hash')->unique();
            $table->text('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });

        $schema->create('invoise_rj_core_f05_state_f05', static function (Blueprint $table): void {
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
            $table->timestamps();
            $table->unique(['tenant_id', 'idempotency_key']);
        });

        $schema->create('invoise_rj_usage_quota_ledger', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('feature_id')->index();
            $table->string('record_id')->index();
            $table->integer('units_consumed')->default(1);
            $table->string('audit_checksum');
            $table->timestamp('recorded_at');
        });
    }

    private function seedApiKeys(): void
    {
        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_write',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha_admin',
            'key_name' => 'Alpha Write Key',
            'token_hash' => InvoiseCrypto::sha256Hex(self::TOKEN_ALPHA_WRITE),
            'roles_json' => ['portal:write', 'portal:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_read',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha_reader',
            'key_name' => 'Alpha Read Key',
            'token_hash' => InvoiseCrypto::sha256Hex(self::TOKEN_ALPHA_READ),
            'roles_json' => ['portal:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_forbidden',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha_guest',
            'key_name' => 'Alpha Forbidden Key',
            'token_hash' => InvoiseCrypto::sha256Hex(self::TOKEN_ALPHA_FORBIDDEN),
            'roles_json' => ['guest:only'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_beta_write',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta_admin',
            'key_name' => 'Beta Write Key',
            'token_hash' => InvoiseCrypto::sha256Hex(self::TOKEN_BETA_WRITE),
            'roles_json' => ['portal:write', 'portal:read'],
            'is_revoked' => false,
        ]);
    }
}
