<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Ts\TsBillingMeteringSidecarApiAdapter;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class TsBillingMeteringSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/ts-billing-metering-sidecar-api';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
        ]);
        DB::purge('sqlite');
        DB::setDefaultConnection('sqlite');

        Schema::connection('sqlite')->dropIfExists('invoise_rj_core_f01_state_f01');
        $migration = require base_path('database/migrations/2026_12_15_000001_create_invoise_rj_core_f01_state_f01_table.php');
        $migration->up();
    }

    private function validPayload(): array
    {
        return [
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'billing_period' => '2026-12',
            'currency' => 'USD',
            'tax_rate_bps' => 700,
            'metering_events' => [
                [
                    'event_id' => 'evt-sec-confidential-991',
                    'metric_key' => 'enterprise_seat',
                    'quantity' => 10,
                    'unit_price_minor' => 9900,
                ],
            ],
        ];
    }

    private function seedTenantAlphaExecution(string $idempotencyKey): array
    {
        $response = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => $idempotencyKey,
            'X-Correlation-Id' => 'corr-seed-' . $idempotencyKey,
            'ZedToken' => 'zt_v1_validtoken12345678',
        ])->postJson(self::BASE_URI, $this->validPayload());

        $response->assertStatus(201);

        return $response->json();
    }

    public function test_cross_tenant_idor_on_get_execution_returns_403_and_leaks_zero_data(): void
    {
        $seeded = $this->seedTenantAlphaExecution('idem-idor-get');
        $executionId = $seeded['execution_id'];
        $checksum = $seeded['audit_checksum'];

        $idorResponse = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Actor-Role' => 'billing_operator',
        ])->getJson(self::BASE_URI . '/' . $executionId);

        $idorResponse->assertStatus(403);
        $rawBody = (string) $idorResponse->getContent();
        $this->assertStringNotContainsString($checksum, $rawBody);
        $this->assertStringNotContainsString('evt-sec-confidential-991', $rawBody);
        $this->assertStringNotContainsString('tenant-alpha', $rawBody);
    }

    public function test_cross_tenant_idor_on_transitions_returns_403_and_does_not_mutate_state(): void
    {
        $seeded = $this->seedTenantAlphaExecution('idem-idor-trans');
        $executionId = $seeded['execution_id'];

        $idorResponse = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Actor-Role' => 'billing_operator',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transitions', [
            'target_state' => 'COMPLETED',
            'expected_version' => 1,
        ]);

        $idorResponse->assertStatus(403);

        // Verify tenant-alpha record remains untouched
        $verify = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_reader',
        ])->getJson(self::BASE_URI . '/' . $executionId);
        $verify->assertStatus(200);
        $this->assertSame('CHECKPOINTED', $verify->json('status'));
        $this->assertSame(1, $verify->json('version'));
    }

    public function test_cross_tenant_idor_on_stream_returns_403_and_leaks_zero_events(): void
    {
        $seeded = $this->seedTenantAlphaExecution('idem-idor-stream');
        $executionId = $seeded['execution_id'];

        $idorResponse = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Actor-Role' => 'billing_reader',
        ])->get(self::BASE_URI . '/' . $executionId . '/stream');

        $idorResponse->assertStatus(403);
        $rawBody = (string) $idorResponse->getContent();
        $this->assertStringNotContainsString(TsBillingMeteringSidecarApiSchema::EVENT_TYPE, $rawBody);
        $this->assertStringNotContainsString('tenant-alpha', $rawBody);
    }

    public function test_missing_tenant_header_fails_closed_with_401(): void
    {
        $postResponse = $this->withHeaders([
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => 'idem-no-tenant',
        ])->postJson(self::BASE_URI, $this->validPayload());
        $postResponse->assertStatus(401);

        $getResponse = $this->withHeaders([
            'X-Actor-Role' => 'billing_reader',
        ])->getJson(self::BASE_URI . '/exec-missing-tenant');
        $getResponse->assertStatus(401);
    }

    public function test_missing_or_unknown_actor_role_fails_closed_with_403(): void
    {
        $missingRole = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'Idempotency-Key' => 'idem-no-role',
        ])->postJson(self::BASE_URI, $this->validPayload());
        $missingRole->assertStatus(403);

        $unknownRole = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'untrusted_external_role',
            'Idempotency-Key' => 'idem-bad-role',
        ])->postJson(self::BASE_URI, $this->validPayload());
        $unknownRole->assertStatus(403);
    }

    public function test_billing_reader_cannot_execute_or_transition_mutations(): void
    {
        $seeded = $this->seedTenantAlphaExecution('idem-reader-guard');
        $executionId = $seeded['execution_id'];

        $postAsReader = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_reader',
            'Idempotency-Key' => 'idem-reader-post',
        ])->postJson(self::BASE_URI, $this->validPayload());
        $postAsReader->assertStatus(403);

        $transitionAsReader = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_reader',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transitions', [
            'target_state' => 'COMPLETED',
            'expected_version' => 1,
        ]);
        $transitionAsReader->assertStatus(403);
    }

    public function test_malformed_zedtoken_header_is_rejected_with_422(): void
    {
        // Too short
        $shortToken = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => 'idem-zed-short',
            'ZedToken' => 'ab',
        ])->postJson(self::BASE_URI, $this->validPayload());
        $shortToken->assertStatus(422);

        // Injection / illegal characters
        $injectedToken = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_operator',
            'Idempotency-Key' => 'idem-zed-inject',
            'ZedToken' => "zt_valid_12345\r\nX-Evil: 1",
        ])->postJson(self::BASE_URI, $this->validPayload());
        $injectedToken->assertStatus(422);
    }

    public function test_missing_idempotency_key_on_post_is_rejected_with_422(): void
    {
        $response = $this->withHeaders([
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Role' => 'billing_operator',
            'ZedToken' => 'zt_v1_validtoken12345678',
        ])->postJson(self::BASE_URI, $this->validPayload());

        $response->assertStatus(422);
    }

    public function test_adapter_ssrf_defense_blocks_metadata_and_loopback_targets(): void
    {
        $adapter = new TsBillingMeteringSidecarApiAdapter(['mode' => 'standalone', 'require_mtls' => false]);

        $blocked = [
            'https://169.254.169.254/latest/meta-data/iam/security-credentials/',
            'https://127.0.0.1:8443/internal',
            'http://billing-sidecar.meridian.example/v1/meter',
        ];

        foreach ($blocked as $uri) {
            $thrown = false;
            try {
                $adapter->validateEndpoint($uri);
            } catch (\Throwable) {
                $thrown = true;
            }
            $this->assertTrue($thrown, "Expected SSRF endpoint to be rejected: {$uri}");
        }
    }
}
