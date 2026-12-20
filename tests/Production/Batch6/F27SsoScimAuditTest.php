<?php

declare(strict_types=1);

namespace Tests\Production\Batch6;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Controllers\F27SsoScimAuditController;
use App\Production\Batch6\Repositories\F27SsoScimAuditRepository;
use App\Production\Batch6\Services\F27SsoScimAuditService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F27SsoScimAuditTest extends TestCase
{
    private Capsule $capsule;
    private F27SsoScimAuditController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f27_alpha_secret_0001';
    private string $betaKey = 'inv_test_f27_beta_secret_0002';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch6-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('f', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();
        $schema->create('invoise_api_keys', function (Blueprint $table): void {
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
        $schema->create('invoise_rj_enterprise_scim_sync_f27', function (Blueprint $table): void {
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
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_f27',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta_f27',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F27SsoScimAuditService(new F27SsoScimAuditRepository(), $this->resilience);
        $this->controller = new F27SsoScimAuditController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f27-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/sso-scim-audit', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);
        return $req;
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function validPayload(array $overrides = []): array
    {
        return array_merge([
            'contract_version' => 'contracts.auth.rebac.grpc.v1',
            'protocol' => 'oidc',
            'idp_issuer' => 'https://idp.enterprise.example.com/oauth2/default',
            'audience' => 'api://invoise-rj',
            'assertion_signature_hex' => str_repeat('ab', 32),
            'expires_at_epoch' => time() + 3600,
            'idp_client_secret' => 'super-sensitive-idp-secret-xyz',
            'scim_groups' => [
                [
                    'group_id' => 'finance_ops',
                    'role' => 'operator',
                    'members' => ['alice', 'bob'],
                ],
                [
                    'group_id' => 'tenant_alpha:sec_audit',
                    'role' => 'auditor',
                    'members' => ['carol'],
                ],
            ],
        ], $overrides);
    }

    public function testHappyPathScimMappingHashChainSecretVaultingAndReplay(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        $raw1 = (string) $res1->getContent();
        self::assertStringNotContainsString('super-sensitive-idp-secret-xyz', $raw1);

        $json1 = json_decode($raw1, true);
        self::assertSame('com.meridian.r20.sso_saml_oidc_scim_immutable_audit_log.v1', $json1['event']['type']);
        self::assertSame('OWN-19', $json1['data']['result']['contract_id']);
        self::assertTrue($json1['data']['result']['idp_secret_vaulted']);
        self::assertSame(hash('sha256', 'super-sensitive-idp-secret-xyz'), $json1['data']['result']['idp_secret_fingerprint']);
        self::assertSame(6, $json1['data']['result']['tuple_count']);
        self::assertContains('tenant:tenant_alpha#operator@user:alice', $json1['data']['result']['rebac_tuples']);
        self::assertContains('group:tenant_alpha:finance_ops#member@user:bob', $json1['data']['result']['rebac_tuples']);
        self::assertContains('tenant:tenant_alpha#auditor@user:carol', $json1['data']['result']['rebac_tuples']);
        self::assertTrue($json1['data']['result']['sla_met']);
        self::assertSame(F27SsoScimAuditService::GENESIS_AUDIT_HASH, $json1['data']['result']['prev_audit_hash']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', (string) $json1['data']['result']['audit_chain_head']);

        $dbRow = $this->capsule->table('invoise_rj_enterprise_scim_sync_f27')->where('id', $json1['data']['id'])->first();
        self::assertNotNull($dbRow);
        self::assertStringNotContainsString('super-sensitive-idp-secret-xyz', (string) $dbRow->payload_json);
        self::assertStringNotContainsString('super-sensitive-idp-secret-xyz', (string) $dbRow->result_json);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        $json2 = json_decode((string) $res2->getContent(), true);
        self::assertTrue($json2['replayed']);
    }

    public function testHashChainLinksConsecutiveEvents(): void
    {
        $res1 = json_decode((string) $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['protocol' => 'saml2']), $this->alphaKey, 'idem-chain-1')
        )->getContent(), true);
        $head1 = (string) $res1['data']['result']['audit_chain_head'];

        $res2 = json_decode((string) $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['prev_audit_hash' => $head1]), $this->alphaKey, 'idem-chain-2')
        )->getContent(), true);

        self::assertSame($head1, $res2['data']['result']['prev_audit_hash']);
        self::assertNotSame($head1, $res2['data']['result']['audit_chain_head']);
    }

    public function testRejectsExpiredUnsignedInvalidIssuerAndCrossTenantGroups(): void
    {
        $expired = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['expires_at_epoch' => time() - 10]), $this->alphaKey, 'idem-exp')
        );
        self::assertSame(400, $expired->getStatusCode());

        $unsigned = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['assertion_signature_hex' => '']), $this->alphaKey, 'idem-uns')
        );
        self::assertSame(400, $unsigned->getStatusCode());

        $httpIssuer = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['idp_issuer' => 'http://idp.insecure.example.com']), $this->alphaKey, 'idem-http')
        );
        self::assertSame(400, $httpIssuer->getStatusCode());

        $crlfIssuer = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload(['idp_issuer' => "https://idp.example.com\r\nX-Injected: 1"]), $this->alphaKey, 'idem-crlf')
        );
        self::assertSame(400, $crlfIssuer->getStatusCode());

        $crossTenant = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload([
                'scim_groups' => [['group_id' => 'tenant_beta:admins', 'role' => 'admin', 'members' => ['mallory']]],
            ]), $this->alphaKey, 'idem-cross')
        );
        self::assertSame(400, $crossTenant->getStatusCode());

        $badRole = $this->controller->execute(
            $this->makeRequest('POST', $this->validPayload([
                'scim_groups' => [['group_id' => 'ops', 'role' => 'superroot', 'members' => ['alice']]],
            ]), $this->alphaKey, 'idem-role')
        );
        self::assertSame(400, $badRole->getStatusCode());
    }

    public function testFailClosedAuthSpoofedHeaderAndCrossTenantIdor(): void
    {
        self::assertSame(401, $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testOptimisticLockConflictAndIndexListing(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-opt'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $list = $this->controller->index($this->makeRequest('GET', [], $this->alphaKey));
        self::assertSame(200, $list->getStatusCode());
        $listJson = json_decode((string) $list->getContent(), true);
        self::assertSame(1, $listJson['count']);

        self::assertSame(200, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'revoked'], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(409, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'synced'], $this->alphaKey), $id)->getStatusCode());
    }

    public function testDegradedFallbackAndSoftDeleteWithoutLedgerRefund(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg-f27'));
        self::assertSame(201, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('degraded_staged', $json['data']['status']);
        self::assertTrue($json['data']['result']['outbox_staged']);

        $id = (string) $json['data']['id'];
        $del = json_decode((string) $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id)->getContent(), true);
        self::assertTrue($del['data']['deleted']);
        self::assertSame(6, $del['data']['immutable_quota_consumed']);
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
    }
}
