<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\FrozenSdkGatewayServiceProvider;
use Illuminate\Support\Facades\DB;
use Sdk\V1\ApiKeyGrantManager;
use Sdk\V1\FrozenContractCompatibilityChecker;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksSchema;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksService;
use Sdk\V1\TenantAuthorizer;
use Tests\TestCase;

final class FrozenSdkGatewayApiAndSecurityTest extends TestCase
{
    private const BASE_URL = '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_18_000016_create_invoise_rj_api_key_grants_f16_table.php');
        $migration->up();

        $this->app->register(FrozenSdkGatewayServiceProvider::class);
    }

    public function test_healthz_returns_ok_with_core_unique_metadata(): void
    {
        $response = $this->getJson(self::BASE_URL . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature_id', FrozenV10OpenapiGrpcTypedClientSdksSchema::FEATURE_ID)
            ->assertJsonPath('frozen_version', FrozenContractCompatibilityChecker::FROZEN_VERSION)
            ->assertJsonPath('contract.contract_id', FrozenV10OpenapiGrpcTypedClientSdksSchema::CONTRACT_ID)
            ->assertJsonPath('contract.contract_schema', FrozenV10OpenapiGrpcTypedClientSdksSchema::CONTRACT_SCHEMA);
    }

    public function test_issue_grant_under_15ms_idempotency_replay_conflict_and_get_by_id(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ . ',' . TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-sdk-grant-1001',
        ];

        $payload = [
            'client_name' => 'Billing Sync Worker',
            'scopes' => ['sdk:v1:invoices:read', 'sdk:v1:grpc:invoke'],
            'ttl_seconds' => 86400,
            'sdk_languages' => ['typescript', 'python'],
        ];

        // 1. Initial grant issuance -> 201 + <15ms auth/validation SLA
        $issueResponse = $this->postJson(self::BASE_URL . '/grants', $payload, $headers);

        $issueResponse->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('degraded', false)
            ->assertJsonPath('grant.tenant_id', 'tenant-alpha')
            ->assertJsonPath('grant.status', ApiKeyGrantManager::STATUS_ACTIVE)
            ->assertJsonPath('grant.cloudevent.specversion', '1.0')
            ->assertJsonPath('grant.cloudevent.type', FrozenV10OpenapiGrpcTypedClientSdksSchema::EVENT_TYPE)
            ->assertJsonPath('grant.cloudevent.source', FrozenV10OpenapiGrpcTypedClientSdksSchema::EVENT_SOURCE);

        $grantId = (string) $issueResponse->json('grant.id');
        $plainKey = (string) $issueResponse->json('grant.plain_api_key');
        $checksum = (string) $issueResponse->json('grant.audit_checksum');

        self::assertNotSame('', $plainKey);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $checksum);
        self::assertLessThan(ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS, (float) $issueResponse->json('auth_validation_ms'));
        self::assertTrue((bool) $issueResponse->json('sla_met'));

        // 2. Idempotent replay with same key + same payload -> 200
        $replayResponse = $this->postJson(self::BASE_URL . '/grants', $payload, $headers);
        $replayResponse->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('grant.id', $grantId);
        self::assertNull($replayResponse->json('grant.plain_api_key'));

        // 3. Idempotency conflict with same key + different payload -> 409
        $conflictPayload = $payload;
        $conflictPayload['client_name'] = 'Mutated Client Name';
        $conflictResponse = $this->postJson(self::BASE_URL . '/grants', $conflictPayload, $headers);
        $conflictResponse->assertStatus(409)
            ->assertJsonPath('error.code', 'IDEMPOTENCY_PAYLOAD_CONFLICT');

        // 4. Get by ID as owning tenant with read scope -> 200
        $getResponse = $this->getJson(self::BASE_URL . '/' . $grantId, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);

        $getResponse->assertStatus(200)
            ->assertJsonPath('grant.id', $grantId)
            ->assertJsonPath('grant.tenant_id', 'tenant-alpha')
            ->assertJsonPath('grant.audit_checksum', $checksum);
        self::assertNull($getResponse->json('grant.plain_api_key'));
    }

    public function test_frozen_contract_breaking_change_detection(): void
    {
        $checker = new FrozenContractCompatibilityChecker();
        $brokenCandidate = $checker->frozenV1Baseline();
        unset($brokenCandidate['endpoints']['get_grant']);
        $brokenCandidate['endpoints']['issue_grant']['request_fields']['ttl_seconds'] = 'boolean';

        $response = $this->postJson(self::BASE_URL . '/grants', [
            'client_name' => 'Breaking Change Probe',
            'scopes' => ['sdk:v1:invoices:read'],
            'candidate_contract' => $brokenCandidate,
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-breaking-2001',
        ]);

        $response->assertStatus(422)
            ->assertJsonPath('error.code', 'FROZEN_CONTRACT_BREAKING_CHANGE');

        /** @var FrozenV10OpenapiGrpcTypedClientSdksService $service */
        $service = $this->app->make(FrozenV10OpenapiGrpcTypedClientSdksService::class);
        $verification = $service->verifyCompatibility('tenant-alpha', [TenantAuthorizer::SCOPE_READ], $brokenCandidate);
        self::assertFalse((bool) $verification['compatibility']['compatible']);
    }

    public function test_cross_tenant_idor_missing_or_invalid_tenant_and_read_only_scope_denied(): void
    {
        $issue = $this->postJson(self::BASE_URL . '/grants', [
            'client_name' => 'Tenant Alpha Client',
            'scopes' => ['sdk:v1:invoices:read'],
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-idor-3001',
        ]);
        $issue->assertStatus(201);
        $grantId = (string) $issue->json('grant.id');

        // Cross-tenant IDOR attempt by tenant-beta -> 403
        $idorResponse = $this->getJson(self::BASE_URL . '/' . $grantId, [
            'X-Tenant-Id' => 'tenant-beta',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $idorResponse->assertStatus(403)
            ->assertJsonPath('error.code', 'CROSS_TENANT_IDOR_DENIED');

        // Missing X-Tenant-Id -> 401
        $missingTenant = $this->getJson(self::BASE_URL . '/' . $grantId, [
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $missingTenant->assertStatus(401)
            ->assertJsonPath('error.code', 'TENANT_REQUIRED');

        // Invalid X-Tenant-Id -> 403
        $invalidTenant = $this->getJson(self::BASE_URL . '/' . $grantId, [
            'X-Tenant-Id' => '../invalid tenant!!',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $invalidTenant->assertStatus(403)
            ->assertJsonPath('error.code', 'INVALID_TENANT_ID');

        // Read-only scope trying to issue grant -> 403
        $readOnlyIssue = $this->postJson(self::BASE_URL . '/grants', [
            'client_name' => 'Unauthorized Execute Attempt',
            'scopes' => ['sdk:v1:invoices:read'],
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
            'Idempotency-Key' => 'idem-readonly-3002',
        ]);
        $readOnlyIssue->assertStatus(403)
            ->assertJsonPath('error.code', 'INSUFFICIENT_SCOPE');
    }

    public function test_degraded_fallback_completes_under_500ms(): void
    {
        $startedAt = hrtime(true);
        $degradedResponse = $this->postJson(self::BASE_URL . '/grants', [
            'client_name' => 'Degraded Fallback Client',
            'scopes' => ['sdk:v1:invoices:read'],
            'force_degraded' => true,
        ], [
            'X-Tenant-Id' => 'tenant-gamma',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-degraded-4001',
        ]);
        $wallMs = (hrtime(true) - $startedAt) / 1_000_000;

        $degradedResponse->assertStatus(201)
            ->assertJsonPath('degraded', true)
            ->assertJsonPath('fallback_mode', 'local_frozen_manifest_cache')
            ->assertJsonPath('degraded_sla_met', true);

        self::assertLessThan(FrozenV10OpenapiGrpcTypedClientSdksService::DEGRADED_SLA_MS, (float) $degradedResponse->json('auth_validation_ms'));
        self::assertLessThan(500.0, $wallMs);
    }
}
