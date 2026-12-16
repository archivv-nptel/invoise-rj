<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Client\ClientSelfServicePaymentPortalsSchema;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class ClientPaymentPortalApiTest extends TestCase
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

    private function operatorHeaders(string $idempotencyKey = 'idem-api-001', string $tenantId = 'tenant_alpha'): array
    {
        return [
            'Accept' => 'application/json',
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => 'portal_operator',
            'Idempotency-Key' => $idempotencyKey,
            'X-Correlation-Id' => 'corr-api-001',
            'X-Zed-Token' => 'zt_valid_api_001',
        ];
    }

    private function viewerHeaders(string $tenantId = 'tenant_alpha'): array
    {
        return [
            'Accept' => 'application/json',
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => 'viewer',
            'X-Correlation-Id' => 'corr-api-viewer-001',
            'X-Zed-Token' => 'zt_valid_api_001',
        ];
    }

    private function validExecutePayload(array $overrides = []): array
    {
        return array_merge([
            'schema_version' => $this->schemaVersion(),
            'client_id' => 'cli_portal_001',
            'invoice_id' => 'inv_2026_0001',
            'amount' => '199.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'portal_session_id' => 'psess_portal_001',
        ], $overrides);
    }

    public function testExecuteCreatesVerificationAndReturns201(): void
    {
        $response = $this->withHeaders($this->operatorHeaders('idem-exec-201'))
            ->postJson(self::BASE_URI, $this->validExecutePayload());

        $response->assertStatus(201)
            ->assertJsonStructure([
                'execution_id',
                'status',
                'version',
                'audit_checksum',
                'replayed',
                'degraded_fallback_used',
                'data',
            ])
            ->assertJson([
                'version' => 1,
                'replayed' => false,
                'degraded_fallback_used' => false,
            ]);

        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $response->json('audit_checksum'));
    }

    public function testIdempotentReplayReturns200AndMutatedPayloadReturns409(): void
    {
        $payload = $this->validExecutePayload();

        $created = $this->withHeaders($this->operatorHeaders('idem-replay-001'))
            ->postJson(self::BASE_URI, $payload);
        $created->assertStatus(201);

        $replayed = $this->withHeaders($this->operatorHeaders('idem-replay-001'))
            ->postJson(self::BASE_URI, $payload);
        $replayed->assertStatus(200)
            ->assertJson([
                'execution_id' => $created->json('execution_id'),
                'version' => 1,
                'audit_checksum' => $created->json('audit_checksum'),
                'replayed' => true,
            ]);

        $mutated = $this->withHeaders($this->operatorHeaders('idem-replay-001'))
            ->postJson(self::BASE_URI, $this->validExecutePayload(['amount' => '555.00']));
        $mutated->assertStatus(409)
            ->assertJsonStructure([
                'error_envelope' => ['error_code'],
            ]);
    }

    public function testShowReturns200ForViewer(): void
    {
        $created = $this->withHeaders($this->operatorHeaders('idem-show-001'))
            ->postJson(self::BASE_URI, $this->validExecutePayload());
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');

        $shown = $this->withHeaders($this->viewerHeaders())
            ->getJson(self::BASE_URI . '/' . $executionId);

        $shown->assertStatus(200)
            ->assertJson([
                'execution_id' => $executionId,
                'version' => 1,
                'audit_checksum' => $created->json('audit_checksum'),
            ]);
    }

    public function testTransitionAdvancesToPaymentInitiatedAndRejectsStaleVersionWith409(): void
    {
        $created = $this->withHeaders($this->operatorHeaders('idem-trans-001'))
            ->postJson(self::BASE_URI, $this->validExecutePayload());
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');
        $initialChecksum = (string) $created->json('audit_checksum');

        $transitioned = $this->withHeaders($this->operatorHeaders('idem-trans-002'))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
                'target_status' => 'PAYMENT_INITIATED',
                'expected_version' => 1,
                'schema_version' => $this->schemaVersion(),
                'reason' => 'Client clicked pay now in portal',
            ]);

        $transitioned->assertStatus(200)
            ->assertJson([
                'execution_id' => $executionId,
                'status' => 'PAYMENT_INITIATED',
                'version' => 2,
            ]);

        $this->assertNotSame($initialChecksum, (string) $transitioned->json('audit_checksum'));

        $stale = $this->withHeaders($this->operatorHeaders('idem-trans-003'))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
                'target_status' => 'PAYMENT_INITIATED',
                'expected_version' => 1,
                'schema_version' => $this->schemaVersion(),
                'reason' => 'Stale retry',
            ]);

        $stale->assertStatus(409)
            ->assertJsonStructure([
                'error_envelope' => ['error_code'],
            ]);
    }

    public function testSseStreamReturns200CloudEventsForViewer(): void
    {
        $created = $this->withHeaders($this->operatorHeaders('idem-stream-001'))
            ->postJson(self::BASE_URI, $this->validExecutePayload());
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');

        $response = $this->withHeaders(array_merge($this->viewerHeaders(), [
            'Accept' => 'text/event-stream',
        ]))->get(self::BASE_URI . '/' . $executionId . '/stream');

        $response->assertStatus(200);
        $contentType = (string) $response->headers->get('Content-Type');
        $this->assertStringContainsString('text/event-stream', $contentType);

        $streamBody = $response->streamedContent();
        $this->assertStringContainsString('data:', $streamBody);
        $this->assertStringContainsString($executionId, $streamBody);
        $this->assertStringContainsString('specversion', $streamBody);
    }

    public function testHealthzReturns200(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200)
            ->assertJsonStructure([
                'status',
            ]);
    }

    public function testInvalidSchemaVersionReturns422(): void
    {
        $response = $this->withHeaders($this->operatorHeaders('idem-invalid-schema'))
            ->postJson(self::BASE_URI, $this->validExecutePayload([
                'schema_version' => 'invalid-schema-999',
            ]));

        $response->assertStatus(422)
            ->assertJsonStructure([
                'error_envelope' => ['error_code'],
            ]);
    }
}
