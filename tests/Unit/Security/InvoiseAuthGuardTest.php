<?php

declare(strict_types=1);

namespace Tests\Unit\Security;

use App\Models\InvoiseApiKey;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class InvoiseAuthGuardTest extends TestCase
{
    private Capsule $capsule;

    protected function setUp(): void
    {
        parent::setUp();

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
    }

    public function test_denies_401_when_no_credentials_or_only_spoofed_headers_supplied(): void
    {
        $guard = new InvoiseAuthGuard();

        $request = Request::create('/api/v2/invoise_rj/billing', 'POST');
        $request->headers->set('X-Tenant-Id', 'tenant_alpha');
        $request->headers->set('X-Actor-Id', 'spoofed_admin');
        $request->headers->set('X-Actor-Roles', 'admin,owner');
        $request->headers->set('X-Actor-Permissions', '*');

        $result = $guard->authenticate($request, ['billing:write']);

        self::assertFalse($result->authenticated);
        self::assertSame(401, $result->statusCode);
        self::assertSame('UNAUTHENTICATED', $result->errorCode);
    }

    public function test_authenticates_valid_db_api_key_via_sha256_lookup(): void
    {
        $rawToken = 'inv_live_prod_secret_token_99887766';
        InvoiseApiKey::query()->create([
            'id' => 'key_01',
            'tenant_id' => 'tenant_acme',
            'actor_id' => 'usr_finance_01',
            'key_name' => 'Primary Billing Key',
            'token_hash' => InvoiseCrypto::sha256Hex($rawToken),
            'roles_json' => ['billing:write', 'billing:read'],
            'is_revoked' => false,
        ]);

        $guard = new InvoiseAuthGuard();
        $request = Request::create('/api/v2/invoise_rj/billing', 'POST');
        $request->headers->set('Authorization', 'Bearer ' . $rawToken);

        $result = $guard->authenticate($request, ['billing:write'], 'tenant_acme');

        self::assertTrue($result->authenticated);
        self::assertSame(200, $result->statusCode);
        self::assertNotNull($result->principal);
        self::assertSame('tenant_acme', $result->principal->tenantId);
        self::assertSame('usr_finance_01', $result->principal->actorId);
        self::assertSame('api_key', $result->principal->authMethod);
    }

    public function test_denies_401_for_revoked_and_expired_api_keys(): void
    {
        $revokedToken = 'inv_revoked_token_11112222';
        InvoiseApiKey::query()->create([
            'id' => 'key_revoked',
            'tenant_id' => 'tenant_acme',
            'actor_id' => 'usr_01',
            'key_name' => 'Revoked Key',
            'token_hash' => InvoiseCrypto::sha256Hex($revokedToken),
            'roles_json' => ['billing:write'],
            'is_revoked' => true,
        ]);

        $expiredToken = 'inv_expired_token_33334444';
        InvoiseApiKey::query()->create([
            'id' => 'key_expired',
            'tenant_id' => 'tenant_acme',
            'actor_id' => 'usr_02',
            'key_name' => 'Expired Key',
            'token_hash' => InvoiseCrypto::sha256Hex($expiredToken),
            'roles_json' => ['billing:write'],
            'is_revoked' => false,
            'expires_at' => now()->subMinute(),
        ]);

        $guard = new InvoiseAuthGuard();

        $r1 = Request::create('/api/v2/test', 'GET');
        $r1->headers->set('X-API-TOKEN', $revokedToken);
        self::assertSame(401, $guard->authenticate($r1, ['billing:write'])->statusCode);

        $r2 = Request::create('/api/v2/test', 'GET');
        $r2->headers->set('X-API-TOKEN', $expiredToken);
        self::assertSame(401, $guard->authenticate($r2, ['billing:write'])->statusCode);
    }

    public function test_denies_403_on_tenant_header_mismatch_and_cross_tenant_body(): void
    {
        $rawToken = 'inv_tenant_scope_token_55667788';
        InvoiseApiKey::query()->create([
            'id' => 'key_scope',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha',
            'key_name' => 'Alpha Key',
            'token_hash' => InvoiseCrypto::sha256Hex($rawToken),
            'roles_json' => ['billing:write'],
            'is_revoked' => false,
        ]);

        $guard = new InvoiseAuthGuard();

        $reqHeaderMismatch = Request::create('/api/v2/test', 'POST');
        $reqHeaderMismatch->headers->set('X-API-TOKEN', $rawToken);
        $reqHeaderMismatch->headers->set('X-Tenant-Id', 'tenant_beta');
        $res1 = $guard->authenticate($reqHeaderMismatch, ['billing:write']);
        self::assertSame(403, $res1->statusCode);
        self::assertSame('TENANT_HEADER_MISMATCH', $res1->errorCode);

        $reqBodyMismatch = Request::create('/api/v2/test', 'POST');
        $reqBodyMismatch->headers->set('X-API-TOKEN', $rawToken);
        $res2 = $guard->authenticate($reqBodyMismatch, ['billing:write'], 'tenant_beta');
        self::assertSame(403, $res2->statusCode);
        self::assertSame('TENANT_MISMATCH', $res2->errorCode);
    }

    public function test_denies_403_on_empty_roles_or_insufficient_role(): void
    {
        $emptyRoleToken = 'inv_empty_role_token_12345678';
        InvoiseApiKey::query()->create([
            'id' => 'key_empty',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_empty',
            'key_name' => 'Empty Roles',
            'token_hash' => InvoiseCrypto::sha256Hex($emptyRoleToken),
            'roles_json' => [],
            'is_revoked' => false,
        ]);

        $readerToken = 'inv_reader_only_token_87654321';
        InvoiseApiKey::query()->create([
            'id' => 'key_reader',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_reader',
            'key_name' => 'Reader Only',
            'token_hash' => InvoiseCrypto::sha256Hex($readerToken),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);

        $guard = new InvoiseAuthGuard();

        $req1 = Request::create('/api/v2/test', 'GET');
        $req1->headers->set('X-API-TOKEN', $emptyRoleToken);
        self::assertSame(403, $guard->authenticate($req1, [])->statusCode);
        self::assertSame('FORBIDDEN_ROLE', $guard->authenticate($req1, [])->errorCode);

        $req2 = Request::create('/api/v2/test', 'POST');
        $req2->headers->set('X-API-TOKEN', $readerToken);
        self::assertSame(403, $guard->authenticate($req2, ['billing:write'])->statusCode);
        self::assertSame('FORBIDDEN_ROLE', $guard->authenticate($req2, ['billing:write'])->errorCode);
    }

    public function test_supports_verified_session_resolver_fallback(): void
    {
        $guard = new InvoiseAuthGuard(
            sessionLookup: static fn (Request $r): ?AuthenticatedPrincipal => $r->headers->get('Cookie') === 'invoise_session=valid'
                ? new AuthenticatedPrincipal('tenant_sess', 'usr_sess', ['admin'], 'session', 'sess_01')
                : null
        );

        $req = Request::create('/api/v2/test', 'GET');
        $req->headers->set('Cookie', 'invoise_session=valid');
        $res = $guard->authenticate($req, ['admin']);

        self::assertTrue($res->authenticated);
        self::assertSame('session', $res->principal?->authMethod);
    }

    public function test_crypto_hmac_and_aes_256_gcm_roundtrip_and_tamper_detection(): void
    {
        $secret = 'super-strong-signing-secret-32-bytes!';
        $sig = InvoiseCrypto::hmacSha256('invoice:1001:paid', $secret);
        self::assertSame(64, strlen($sig));
        self::assertTrue(InvoiseCrypto::verifyHmac('invoice:1001:paid', $sig, $secret));
        self::assertFalse(InvoiseCrypto::verifyHmac('invoice:1001:tampered', $sig, $secret));

        $cipher = InvoiseCrypto::encryptAes256Gcm('sensitive-iban-payload', $secret, 'tenant_alpha');
        self::assertNotSame('sensitive-iban-payload', $cipher);
        self::assertSame('sensitive-iban-payload', InvoiseCrypto::decryptAes256Gcm($cipher, $secret, 'tenant_alpha'));

        $this->expectException(\RuntimeException::class);
        InvoiseCrypto::decryptAes256Gcm($cipher, $secret, 'tenant_beta');
    }
}
