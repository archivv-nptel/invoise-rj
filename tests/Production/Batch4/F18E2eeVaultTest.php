<?php

declare(strict_types=1);

namespace Tests\Production\Batch4;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Controllers\F18E2eeVaultController;
use App\Production\Batch4\Repositories\F18E2eeVaultRepository;
use App\Production\Batch4\Services\F18E2eeVaultService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F18E2eeVaultTest extends TestCase
{
    private Capsule $capsule;
    private F18E2eeVaultController $controller;
    private F18E2eeVaultRepository $repository;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f18_alpha_secret_0001';
    private string $betaKey = 'inv_test_f18_beta_secret_0002';
    private string $encryptionKey = '';

    protected function setUp(): void
    {
        parent::setUp();
        $this->encryptionKey = 'base64:' . base64_encode(str_repeat('v', 32));
        putenv('INVOISE_SIGNING_SECRET=batch4-f18-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=' . $this->encryptionKey);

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

        $schema->create('invoise_rj_security_audit_ledger_f18', function (Blueprint $table): void {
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
            'id' => 'key_f18_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Security Admin',
            'token_hash' => hash('sha256', $this->alphaKey),
            'roles_json' => ['security_admin', 'developer'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f18_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Security Admin',
            'token_hash' => hash('sha256', $this->betaKey),
            'roles_json' => ['security_admin', 'developer'],
            'is_revoked' => false,
        ]);

        $this->repository = new F18E2eeVaultRepository();
        $this->resilience = new TenantResilienceGuard();
        $service = new F18E2eeVaultService($this->repository, $this->resilience);
        $this->controller = new F18E2eeVaultController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(
        string $method,
        array $body,
        ?string $apiKey,
        string $idemKey = 'idem-f18-1',
        ?string $tenantHeader = null,
    ): Request {
        $req = Request::create('/api/v2/invoise_rj/r08-zero-knowledge-e2ee-sensitive-vault-mode', $method, $body);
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
    private function validPayload(string $secret = 'TOP_SECRET_TAX_TIN_9988776655_NEVER_PERSIST'): array
    {
        return [
            'contract_version' => 'contracts.auth.rebac.grpc.v1',
            'vault_id' => 'vault-tax-2026',
            'key_id' => 'kek-tenant-v1',
            'plaintext_secret' => $secret,
            'tuples' => [
                ['object' => 'vault:tax-2026', 'relation' => 'viewer', 'subject' => 'group:finance#member'],
                ['object' => 'group:finance', 'relation' => 'member', 'subject' => 'team:audit#member'],
                ['object' => 'team:audit', 'relation' => 'member', 'subject' => 'user:alice'],
            ],
            'check' => [
                'object' => 'vault:tax-2026',
                'relation' => 'viewer',
                'subject' => 'user:alice',
            ],
        ];
    }

    public function testEncryptsSecretWithTenantAadNeverPersistsPlaintextAndReplaysIdempotently(): void
    {
        $rawSecret = 'SUPER_SENSITIVE_E2EE_VAULT_SECRET_XYZ_42';
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload($rawSecret), $this->alphaKey, 'idem-e2ee-1'));

        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $body1 = (string) $res1->getContent();
        self::assertStringNotContainsString($rawSecret, $body1);

        /** @var array<string, mixed> $json1 */
        $json1 = json_decode($body1, true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('tenant_alpha', $json1['data']['tenant_id']);
        self::assertSame('com.meridian.r20.r08_zero_knowledge_e2ee_sensitive_vault_mode.v1', $json1['event']['type']);
        self::assertFalse($json1['data']['payload']['plaintext_stored']);
        self::assertArrayNotHasKey('plaintext_secret', $json1['data']['payload']);
        self::assertSame('allow', $json1['data']['result']['rebac_decision']);
        self::assertTrue($json1['data']['result']['rebac_telemetry']['within_p99_sla']);
        self::assertLessThan(6.0, $json1['data']['result']['rebac_telemetry']['measured_ms']);

        // Verify raw SQL row contains zero plaintext secret
        $dbRow = $this->capsule->getConnection()
            ->table('invoise_rj_security_audit_ledger_f18')
            ->where('id', $json1['data']['id'])
            ->first();
        self::assertNotNull($dbRow);
        self::assertStringNotContainsString($rawSecret, (string) $dbRow->payload_json);
        self::assertStringNotContainsString($rawSecret, (string) $dbRow->result_json);

        // Verify AES-256-GCM envelope decrypts with tenant_alpha AAD and fails with wrong tenant AAD
        $envelope = (string) $json1['data']['payload']['encrypted_envelope'];
        self::assertSame($rawSecret, InvoiseCrypto::decryptAes256Gcm($envelope, $this->encryptionKey, 'tenant_alpha'));

        $aadRejected = false;
        try {
            InvoiseCrypto::decryptAes256Gcm($envelope, $this->encryptionKey, 'tenant_beta');
        } catch (\RuntimeException) {
            $aadRejected = true;
        }
        self::assertTrue($aadRejected);

        // Idempotency replay returns 200 and same record ID
        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload($rawSecret), $this->alphaKey, 'idem-e2ee-1'));
        self::assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $json2 */
        $json2 = json_decode((string) $res2->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
    }

    public function testRebacTransitiveAllowDenyAndCycleSafety(): void
    {
        // 1. Denied subject (not in group chain)
        $denyPayload = $this->validPayload('SECRET_DENY_CASE_1');
        $denyPayload['check'] = [
            'object' => 'vault:tax-2026',
            'relation' => 'viewer',
            'subject' => 'user:mallory',
        ];
        $resDeny = $this->controller->execute($this->makeRequest('POST', $denyPayload, $this->alphaKey, 'idem-deny-1'));
        self::assertSame(201, $resDeny->getStatusCode());
        /** @var array<string, mixed> $jsonDeny */
        $jsonDeny = json_decode((string) $resDeny->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('deny', $jsonDeny['data']['result']['rebac_decision']);
        self::assertFalse($jsonDeny['data']['result']['rebac_evaluation']['cycle_detected']);

        // 2. Cyclic group graph must terminate safely without infinite loop and fail closed for unauthorized subject
        $cyclicPayload = $this->validPayload('SECRET_CYCLIC_CASE_2');
        $cyclicPayload['tuples'] = [
            ['object' => 'vault:tax-2026', 'relation' => 'viewer', 'subject' => 'group:a#member'],
            ['object' => 'group:a', 'relation' => 'member', 'subject' => 'group:b#member'],
            ['object' => 'group:b', 'relation' => 'member', 'subject' => 'group:a#member'],
        ];
        $cyclicPayload['check'] = [
            'object' => 'vault:tax-2026',
            'relation' => 'viewer',
            'subject' => 'user:eve',
        ];
        $resCyclic = $this->controller->execute($this->makeRequest('POST', $cyclicPayload, $this->alphaKey, 'idem-cycle-1'));
        self::assertSame(201, $resCyclic->getStatusCode());
        /** @var array<string, mixed> $jsonCyclic */
        $jsonCyclic = json_decode((string) $resCyclic->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('deny', $jsonCyclic['data']['result']['rebac_decision']);
        self::assertTrue($jsonCyclic['data']['result']['rebac_evaluation']['cycle_detected']);
        self::assertTrue($jsonCyclic['data']['result']['rebac_telemetry']['within_p99_sla']);
    }

    public function testAuditHashChainingAcrossRecordsAndListEndpoint(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload('SECRET_CHAIN_1'), $this->alphaKey, 'idem-chain-1'));
        self::assertSame(201, $res1->getStatusCode());
        /** @var array<string, mixed> $json1 */
        $json1 = json_decode((string) $res1->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload('SECRET_CHAIN_2'), $this->alphaKey, 'idem-chain-2'));
        self::assertSame(201, $res2->getStatusCode());
        /** @var array<string, mixed> $json2 */
        $json2 = json_decode((string) $res2->getContent(), true, 512, JSON_THROW_ON_ERROR);

        $firstChecksum = (string) $json1['data']['audit_checksum'];
        $secondEnvelopeSha = (string) $json2['data']['payload']['envelope_sha256'];
        $expectedChainHash = InvoiseCrypto::sha256Hex($firstChecksum . ':' . $secondEnvelopeSha . ':tenant_alpha');

        self::assertSame($firstChecksum, $json2['data']['result']['audit_chain']['previous_audit_checksum']);
        self::assertSame($expectedChainHash, $json2['data']['result']['audit_chain_hash']);

        $listRes = $this->controller->index($this->makeRequest('GET', [], $this->alphaKey));
        self::assertSame(200, $listRes->getStatusCode());
        /** @var array<string, mixed> $listJson */
        $listJson = json_decode((string) $listRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $listJson['count']);
    }

    public function testRejectsUnauthenticatedTenantHeaderSpoofingAndCrossTenantIdor(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null, 'idem-unauth'));
        self::assertSame(401, $unauth->getStatusCode());

        $spoofed = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-spoof', 'tenant_beta'));
        self::assertSame(403, $spoofed->getStatusCode());

        $createdRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor-1'));
        self::assertSame(201, $createdRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createdRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $id = (string) $created['data']['id'];

        $idor = $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id);
        self::assertSame(404, $idor->getStatusCode());
    }

    public function testOptimisticLockConflictAndSoftDeleteNoQuotaRefundNoResurrection(): void
    {
        $createdRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload('INITIAL_VAULT_SECRET'), $this->alphaKey, 'idem-crud-1'));
        self::assertSame(201, $createdRes->getStatusCode());
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $createdRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $id = (string) $created['data']['id'];

        $updOk = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'sealed', 'plaintext_secret' => 'ROTATED_SECRET_NEVER_LEAK'], $this->alphaKey),
            $id,
        );
        self::assertSame(200, $updOk->getStatusCode());
        self::assertStringNotContainsString('ROTATED_SECRET_NEVER_LEAK', (string) $updOk->getContent());

        // Stale expected_version -> 409 conflict
        $updConflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'active'], $this->alphaKey),
            $id,
        );
        self::assertSame(409, $updConflict->getStatusCode());

        // Soft delete -> immutable quota consumed stays 1 (no refund), show returns 404, update cannot resurrect
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delJson */
        $delJson = json_decode((string) $delRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(
            404,
            $this->controller->update($this->makeRequest('PUT', ['expected_version' => 2, 'status' => 'active'], $this->alphaKey), $id)->getStatusCode(),
        );
    }

    public function testDegradedTenantUsesDeterministicFailClosedCachedRebacFallback(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload('DEGRADED_SECRET_1'), $this->alphaKey, 'idem-deg-1'));

        self::assertSame(201, $res->getStatusCode());
        self::assertStringNotContainsString('DEGRADED_SECRET_1', (string) $res->getContent());

        /** @var array<string, mixed> $json */
        $json = json_decode((string) $res->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('fail_closed_cached_rebac', $json['data']['result']['fallback_mode']);
        self::assertSame('deny', $json['data']['result']['rebac_decision']);
        self::assertSame('vault_degraded', $json['data']['status']);
    }
}
