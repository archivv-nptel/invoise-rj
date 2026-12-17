<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class MultiCurrencyTaxApiTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/multi-currency-automated-tax-gst';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->artisan('migrate', [
            '--database' => 'sqlite',
            '--path' => 'database/migrations/2026_12_16_000001_create_invoise_rj_core_f02_state_f02_table.php',
            '--realpath' => false,
        ]);
    }

    /**
     * @param array<string, string> $overrides
     * @return array<string, string>
     */
    private function authHeaders(array $overrides = []): array
    {
        return array_merge([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-api-001',
            'X-Zed-Token' => 'zed_token_valid_123456',
            'Idempotency-Key' => 'idem-api-001',
        ], $overrides);
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function validExecutePayload(array $overrides = []): array
    {
        return array_merge([
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'tenant_id' => 'tenant-alpha',
            'idempotency_key' => 'idem-api-001',
            'invoice_id' => 'inv-2026-001',
            'base_currency' => 'USD',
            'target_currency' => 'INR',
            'jurisdiction' => 'IN',
            'fx_rate_override' => '84.00000000',
            'tax_regime' => 'IN_GST',
            'peppol_scheme_id' => '0088',
            'seller_state' => 'MH',
            'buyer_state' => 'MH',
            'metadata' => ['channel' => 'api'],
            'line_items' => [
                [
                    'description' => 'Cloud Billing Suite',
                    'quantity' => '1',
                    'line_id' => 'ln-api-1',
                    'source_currency' => 'USD',
                    'unit_amount' => '100.0000',
                    'tax_category' => 'S',
                    'tax_rate_override' => '0.1800',
                ],
            ],
        ], $overrides);
    }

    public function testFullHttpLifecycleExecuteReplayConflictStatusTransitionSseAndHealthz(): void
    {
        $payload = $this->validExecutePayload();

        // 1. 201 Execute with exact BCMath FX + IN_GST intra-state totals
        $createResponse = $this->withHeaders($this->authHeaders())
            ->postJson(self::BASE_URI, $payload);

        $createResponse->assertStatus(201);
        $created = $createResponse->json();
        self::assertIsArray($created);

        $executionId = (string) ($created['execution_id'] ?? $created['id'] ?? '');
        self::assertNotEmpty($executionId);
        self::assertSame('8400.00', $created['totals']['net_target']);
        self::assertSame('1512.00', $created['totals']['tax_target']);
        self::assertSame('9912.00', $created['totals']['gross_target']);
        $initialChecksum = (string) ($created['audit_checksum'] ?? '');
        self::assertSame(64, strlen($initialChecksum));

        // 2. 200 Idempotent replay with identical audit_checksum
        $replayResponse = $this->withHeaders($this->authHeaders())
            ->postJson(self::BASE_URI, $payload);

        $replayResponse->assertStatus(200);
        self::assertSame($initialChecksum, $replayResponse->json('audit_checksum'));
        self::assertSame($executionId, $replayResponse->json('execution_id') ?? $replayResponse->json('id'));

        // 3. 409 Idempotency conflict on mutated payload
        $mutatedPayload = $this->validExecutePayload(['fx_rate_override' => '85.50000000']);
        $conflictResponse = $this->withHeaders($this->authHeaders())
            ->postJson(self::BASE_URI, $mutatedPayload);
        $conflictResponse->assertStatus(409);

        // 4. 200 Status GET
        $statusResponse = $this->withHeaders($this->authHeaders(['X-Actor-Roles' => 'billing_reader']))
            ->getJson(self::BASE_URI . '/' . $executionId);
        $statusResponse->assertStatus(200);
        self::assertSame($initialChecksum, $statusResponse->json('audit_checksum'));

        // 5. 200 Transition with chained checksum + expected_version optimistic lock
        $transitionPayload = [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'target_state' => 'SETTLED',
            'expected_version' => 1,
            'reason' => 'Wire payment received',
            'metadata' => null,
        ];
        $transitionResponse = $this->withHeaders($this->authHeaders(['X-Correlation-Id' => 'corr-api-002']))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', $transitionPayload);

        $transitionResponse->assertStatus(200);
        $chainedChecksum = (string) ($transitionResponse->json('audit_checksum') ?? '');
        self::assertSame(64, strlen($chainedChecksum));
        self::assertNotSame($initialChecksum, $chainedChecksum);
        self::assertSame('SETTLED', $transitionResponse->json('status'));

        // Stale expected_version -> 409
        $staleResponse = $this->withHeaders($this->authHeaders(['X-Correlation-Id' => 'corr-api-003']))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'target_state' => 'ARCHIVED',
                'expected_version' => 1,
                'reason' => 'Stale version attempt',
            ]);
        $staleResponse->assertStatus(409);

        // 6. 200 SSE stream with CloudEvents type
        $streamResponse = $this->withHeaders($this->authHeaders(['Accept' => 'text/event-stream']))
            ->get(self::BASE_URI . '/' . $executionId . '/stream');

        $streamResponse->assertStatus(200);
        self::assertStringContainsString('text/event-stream', (string) $streamResponse->headers->get('Content-Type'));
        $streamBody = $streamResponse->streamedContent();
        self::assertStringContainsString('com.meridian.r20.multi_currency_automated_tax_gst.v1', $streamBody);

        // 7. 200 /healthz
        $healthResponse = $this->withHeaders($this->authHeaders())
            ->getJson(self::BASE_URI . '/healthz');
        $healthResponse->assertStatus(200);
    }

    public function testMetadataNullAcceptedAndInvalidSchemaOrPeppolRejectedWith422(): void
    {
        // metadata: null accepted
        $nullMetaResponse = $this->withHeaders($this->authHeaders(['Idempotency-Key' => 'idem-meta-null-1']))
            ->postJson(self::BASE_URI, $this->validExecutePayload([
                'idempotency_key' => 'idem-meta-null-1',
                'metadata' => null,
            ]));
        $nullMetaResponse->assertStatus(201);

        // Invalid schema_version -> 422
        $badSchemaResponse = $this->withHeaders($this->authHeaders(['Idempotency-Key' => 'idem-bad-schema-1']))
            ->postJson(self::BASE_URI, $this->validExecutePayload([
                'idempotency_key' => 'idem-bad-schema-1',
                'schema_version' => '99.0.0',
            ]));
        $badSchemaResponse->assertStatus(422);

        // Invalid Peppol scheme ID -> 422
        $badPeppolResponse = $this->withHeaders($this->authHeaders(['Idempotency-Key' => 'idem-bad-peppol-1']))
            ->postJson(self::BASE_URI, $this->validExecutePayload([
                'idempotency_key' => 'idem-bad-peppol-1',
                'peppol_scheme_id' => 'NOT-A-VALID-SCHEME',
            ]));
        $badPeppolResponse->assertStatus(422);
    }
}
