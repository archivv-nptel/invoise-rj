<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Client\ClientSelfServicePaymentPortalsSchema;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class ClientPaymentPortalSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/client-self-service-payment-portals';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
            'foreign_key_constraints' => true,
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_16_000004_create_invoise_rj_core_f05_state_f05_table.php');
        $migration->up();
    }

    private function schemaVersion(): string
    {
        return defined(ClientSelfServicePaymentPortalsSchema::class . '::SCHEMA_VERSION')
            ? ClientSelfServicePaymentPortalsSchema::SCHEMA_VERSION
            : '1.0.0';
    }

    private function createTenantAlphaExecution(string $idempotencyKey = 'idem-sec-seed-001'): array
    {
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'portal_operator',
            'Idempotency-Key' => $idempotencyKey,
            'X-Correlation-Id' => 'corr-sec-seed-001',
            'X-Zed-Token' => 'zt_valid_sec_001',
        ])->postJson(self::BASE_URI, [
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_secret_alpha_991',
            'invoice_id' => 'inv_secret_alpha_882',
            'amount' => '876.54',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_secret_alpha_773',
        ]);

        $response->assertStatus(201);

        return (array) $response->json();
    }

    private function assertZeroTenantAlphaLeak(string $rawBody, array $alphaRecord): void
    {
        $this->assertStringNotContainsString('cli_secret_alpha_991', $rawBody);
        $this->assertStringNotContainsString('inv_secret_alpha_882', $rawBody);
        $this->assertStringNotContainsString('psess_secret_alpha_773', $rawBody);
        $this->assertStringNotContainsString('87654', $rawBody);
        $this->assertStringNotContainsString((string) $alphaRecord['audit_checksum'], $rawBody);
    }

    public function testCrossTenantIdorBlockedWith403AndZeroLeakOnShowTransitionAndStream(): void
    {
        $alphaRecord = $this->createTenantAlphaExecution('idem-idor-001');
        $executionId = (string) $alphaRecord['execution_id'];

        $betaHeaders = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_beta',
            'X-Actor-Role' => 'portal_operator',
            'X-Correlation-Id' => 'corr-idor-beta',
            'X-Zed-Token' => 'zt_valid_beta_001',
        ];

        $showResponse = $this->withHeaders($betaHeaders)
            ->getJson(self::BASE_URI . '/' . $executionId);
        $showResponse->assertStatus(403)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
        $this->assertZeroTenantAlphaLeak((string) $showResponse->getContent(), $alphaRecord);

        $transitionResponse = $this->withHeaders($betaHeaders)
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
                'target_status' => 'PAYMENT_INITIATED',
                'expected_version' => 1,
                'schema_version' => $this->schemaVersion(),
                'reason' => 'Cross-tenant takeover attempt',
            ]);
        $transitionResponse->assertStatus(403)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
        $this->assertZeroTenantAlphaLeak((string) $transitionResponse->getContent(), $alphaRecord);

        $streamResponse = $this->withHeaders(array_merge($betaHeaders, [
            'Accept' => 'text/event-stream',
        ]))->get(self::BASE_URI . '/' . $executionId . '/stream');
        $streamResponse->assertStatus(403);
        $this->assertZeroTenantAlphaLeak((string) $streamResponse->getContent(), $alphaRecord);

        $alphaCheck = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'viewer',
            'X-Correlation-Id' => 'corr-alpha-verify',
            'X-Zed-Token' => 'zt_valid_sec_001',
        ])->getJson(self::BASE_URI . '/' . $executionId);
        $alphaCheck->assertStatus(200)->assertJson(['version' => 1]);
    }

    public function testMissingTenantHeaderReturns401(): void
    {
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Actor-Role' => 'portal_operator',
            'Idempotency-Key' => 'idem-no-tenant',
            'X-Correlation-Id' => 'corr-no-tenant',
            'X-Zed-Token' => 'zt_valid_001',
        ])->postJson(self::BASE_URI, [
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_001',
            'invoice_id' => 'inv_001',
            'amount' => '10.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_001',
        ]);

        $response->assertStatus(401)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
    }

    public function testMissingIdempotencyKeyReturns422(): void
    {
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'portal_operator',
            'X-Correlation-Id' => 'corr-no-idem',
            'X-Zed-Token' => 'zt_valid_001',
        ])->postJson(self::BASE_URI, [
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_001',
            'invoice_id' => 'inv_001',
            'amount' => '10.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_001',
        ]);

        $response->assertStatus(422)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
    }

    public function testViewerRoleBlockedWith403OnExecuteAndTransition(): void
    {
        $executeResponse = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'viewer',
            'Idempotency-Key' => 'idem-viewer-blocked',
            'X-Correlation-Id' => 'corr-viewer-exec',
            'X-Zed-Token' => 'zt_valid_001',
        ])->postJson(self::BASE_URI, [
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_001',
            'invoice_id' => 'inv_001',
            'amount' => '25.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_001',
        ]);

        $executeResponse->assertStatus(403)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);

        $alphaRecord = $this->createTenantAlphaExecution('idem-viewer-trans-seed');
        $executionId = (string) $alphaRecord['execution_id'];

        $transitionResponse = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'viewer',
            'X-Correlation-Id' => 'corr-viewer-trans',
            'X-Zed-Token' => 'zt_valid_001',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
            'target_status' => 'PAYMENT_INITIATED',
            'expected_version' => 1,
            'schema_version' => $this->schemaVersion(),
            'reason' => 'Viewer attempting mutation',
        ]);

        $transitionResponse->assertStatus(403)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
    }

    #[DataProvider('malformedZedTokenProvider')]
    public function testMalformedZedTokenReturns422(string $malformedToken): void
    {
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'portal_operator',
            'Idempotency-Key' => 'idem-bad-zed-' . md5($malformedToken),
            'X-Correlation-Id' => 'corr-bad-zed',
            'X-Zed-Token' => $malformedToken,
        ])->postJson(self::BASE_URI, [
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_001',
            'invoice_id' => 'inv_001',
            'amount' => '30.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_001',
        ]);

        $response->assertStatus(422)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
    }

    public static function malformedZedTokenProvider(): array
    {
        return [
            'spaces and bangs' => ['invalid token !!!'],
            'sql injection chars' => ["zt_1'; DROP TABLE users;--"],
            'script injection' => ['<script>alert(1)</script>'],
            'whitespace only' => ['   '],
        ];
    }

    #[DataProvider('maliciousHeadersProvider')]
    public function testOversizedAndCrlfHeadersReturn422(string $headerName, string $headerValue): void
    {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant_alpha',
            'X-Actor-Role' => 'portal_operator',
            'Idempotency-Key' => 'idem-hdr-check',
            'X-Correlation-Id' => 'corr-hdr-check',
            'X-Zed-Token' => 'zt_valid_001',
        ];
        $headers[$headerName] = $headerValue;

        $response = $this->withHeaders($headers)->postJson(self::BASE_URI, [
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_001',
            'invoice_id' => 'inv_001',
            'amount' => '30.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_001',
        ]);

        $response->assertStatus(422)
            ->assertJsonStructure(['error_envelope' => ['error_code']]);
    }

    public static function maliciousHeadersProvider(): array
    {
        return [
            'oversized idempotency key' => ['Idempotency-Key', str_repeat('a', 300)],
            'oversized correlation id' => ['X-Correlation-Id', str_repeat('c', 300)],
            'oversized tenant id' => ['X-Tenant-Id', str_repeat('t', 300)],
            'crlf in correlation id' => ['X-Correlation-Id', "corr-123\r\nX-Injected: evil"],
            'lf in idempotency key' => ['Idempotency-Key', "idem-123\nX-Injected: evil"],
        ];
    }
}
