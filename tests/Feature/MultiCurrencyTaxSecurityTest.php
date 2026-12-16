<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class MultiCurrencyTaxSecurityTest extends TestCase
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
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function payloadForTenant(string $tenantId, string $idempotencyKey, array $overrides = []): array
    {
        return array_merge([
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'invoice_id' => 'inv-sec-' . $idempotencyKey,
            'source_currency' => 'USD',
            'target_currency' => 'EUR',
            'fx_rate' => '0.92',
            'tax_regime' => 'EU_VAT',
            'peppol_scheme_id' => '0088',
            'metadata' => null,
            'line_items' => [
                [
                    'description' => 'Security Test Item',
                    'quantity' => '1',
                    'unit_price' => '100.00',
                    'tax_rate' => '20.00',
                ],
            ],
        ], $overrides);
    }

    public function testIdorCrossTenantRejectionOnGetTransitionAndStreamWithZeroLeakage(): void
    {
        $victimTenant = 'tenant-victim-confidential-777';
        $attackerTenant = 'tenant-attacker-001';

        $create = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => $victimTenant,
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-sec-create',
            'Idempotency-Key' => 'idem-sec-victim-1',
        ])->postJson(self::BASE_URI, $this->payloadForTenant($victimTenant, 'idem-sec-victim-1'));

        $create->assertStatus(201);
        $executionId = (string) ($create->json('execution_id') ?? $create->json('id') ?? '');
        self::assertNotEmpty($executionId);

        $attackerHeaders = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => $attackerTenant,
            'X-Actor-Roles' => 'tenant_admin',
            'X-Correlation-Id' => 'corr-sec-idor',
        ];

        // Cross-tenant GET -> 403, zero victim tenant leakage
        $getResp = $this->flushHeaders()->withHeaders($attackerHeaders)->getJson(self::BASE_URI . '/' . $executionId);
        $getResp->assertStatus(403);
        self::assertStringNotContainsString($victimTenant, (string) $getResp->getContent());

        // Cross-tenant Transition -> 403, zero victim tenant leakage
        $transitionResp = $this->flushHeaders()->withHeaders($attackerHeaders)->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
                'target_state' => 'SETTLED',
                'expected_version' => 1,
                'reason' => 'Cross-tenant tamper attempt',
            ]
        );
        $transitionResp->assertStatus(403);
        self::assertStringNotContainsString($victimTenant, (string) $transitionResp->getContent());

        // Cross-tenant Stream -> 403, zero victim tenant leakage
        $streamResp = $this->flushHeaders()->withHeaders(array_merge($attackerHeaders, ['Accept' => 'text/event-stream']))
            ->get(self::BASE_URI . '/' . $executionId . '/stream');
        $streamResp->assertStatus(403);
        self::assertStringNotContainsString($victimTenant, (string) $streamResp->getContent());
    }

    public function testFailClosedRbacMissingAuthReturns401AndReaderBlockedWith403(): void
    {
        $payload = $this->payloadForTenant('tenant-alpha', 'idem-sec-rbac-1');

        // Missing X-Tenant-Id -> 401
        $missingTenant = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-sec-401-a',
            'Idempotency-Key' => 'idem-sec-rbac-1',
        ])->postJson(self::BASE_URI, $payload);
        $missingTenant->assertStatus(401);

        // Missing X-Actor-Roles -> 401
        $missingRole = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Correlation-Id' => 'corr-sec-401-b',
            'Idempotency-Key' => 'idem-sec-rbac-1',
        ])->postJson(self::BASE_URI, $payload);
        $missingRole->assertStatus(401);

        // billing_reader blocked on POST execute -> 403
        $readerExecute = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_reader',
            'X-Correlation-Id' => 'corr-sec-403-exec',
            'Idempotency-Key' => 'idem-sec-rbac-1',
        ])->postJson(self::BASE_URI, $payload);
        $readerExecute->assertStatus(403);

        // Create valid record as operator, then block billing_reader on POST transition -> 403
        $created = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-sec-op-create',
            'Idempotency-Key' => 'idem-sec-rbac-op',
        ])->postJson(self::BASE_URI, $this->payloadForTenant('tenant-alpha', 'idem-sec-rbac-op'));
        $created->assertStatus(201);
        $executionId = (string) ($created->json('execution_id') ?? $created->json('id') ?? '');

        $readerTransition = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_reader',
            'X-Correlation-Id' => 'corr-sec-403-trans',
        ])->postJson(self::BASE_URI . '/' . $executionId . '/transition', [
            'schema_version' => MultiCurrencyAutomatedTaxGstSchema::SCHEMA_VERSION,
            'target_state' => 'SETTLED',
            'expected_version' => 1,
            'reason' => 'Reader attempting mutation',
        ]);
        $readerTransition->assertStatus(403);
    }

    public function testMalformedZedTokenCrlfInjectionAndOversizedHeaderReturn422(): void
    {
        $payload = $this->payloadForTenant('tenant-alpha', 'idem-sec-hdr-1');

        // Malformed ZedToken -> 422
        $badZed = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => 'corr-sec-zed',
            'X-Zed-Token' => 'bad!!token',
            'Idempotency-Key' => 'idem-sec-hdr-1',
        ])->postJson(self::BASE_URI, $payload);
        $badZed->assertStatus(422);

        // CR/LF header injection -> 422
        $crlf = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => "corr-inject\r\nX-Evil: 1",
            'Idempotency-Key' => 'idem-sec-hdr-2',
        ])->postJson(self::BASE_URI, $this->payloadForTenant('tenant-alpha', 'idem-sec-hdr-2'));
        $crlf->assertStatus(422);

        // Oversized header -> 422
        $oversized = $this->flushHeaders()->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Actor-Roles' => 'billing_operator',
            'X-Correlation-Id' => str_repeat('X', 512),
            'Idempotency-Key' => 'idem-sec-hdr-3',
        ])->postJson(self::BASE_URI, $this->payloadForTenant('tenant-alpha', 'idem-sec-hdr-3'));
        $oversized->assertStatus(422);
    }
}
