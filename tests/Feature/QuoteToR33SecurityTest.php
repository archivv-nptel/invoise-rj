<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class QuoteToR33SecurityTest extends TestCase
{
    private const BASE_URL = '/api/v2/invoise_rj/quote-to-r33-signature-to-invoice';
    private const STATE_TABLE = 'invoise_rj_core_f06_state_f06';

    protected function setUp(): void
    {
        parent::setUp();
        $this->ensureStateTableMigrated();
    }

    protected function tearDown(): void
    {
        if (Schema::hasTable(self::STATE_TABLE)) {
            DB::table(self::STATE_TABLE)->delete();
        }
        parent::tearDown();
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function validExecutePayload(array $overrides = []): array
    {
        return array_merge([
            'quote_id' => 'Q-SECRET-ALPHA-01',
            'client_id' => 'CLIENT-ALPHA-01',
            'currency' => 'USD',
            'r33_signer_email' => 'ceo@tenant-a.example.com',
            'line_items' => [
                ['description' => 'Enterprise Agreement', 'quantity' => 1, 'unit_price' => 2500.00],
            ],
        ], $overrides);
    }

    public function testIdorProtectionRejectsCrossTenantReadStreamAndTransition(): void
    {
        $created = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'Idempotency-Key' => 'idem-idor-alpha-01',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
            ]
        );
        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');
        $alphaChecksum = (string) $created->json('record.audit_checksum');

        $tenantBHeaders = [
            'X-Tenant-Id' => 'tenant-beta',
            'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
        ];

        $getResponse = $this->getJson(self::BASE_URL . '/' . $recordId, $tenantBHeaders);
        self::assertContains($getResponse->getStatusCode(), [403, 404]);
        self::assertStringNotContainsString('Q-SECRET-ALPHA-01', (string) $getResponse->getContent());
        self::assertStringNotContainsString($alphaChecksum, (string) $getResponse->getContent());

        $streamResponse = $this->getJson(self::BASE_URL . '/' . $recordId . '/stream', $tenantBHeaders);
        self::assertContains($streamResponse->getStatusCode(), [403, 404]);
        self::assertStringNotContainsString('Q-SECRET-ALPHA-01', (string) $streamResponse->getContent());

        $transitionResponse = $this->postJson(
            self::BASE_URL . '/' . $recordId . '/transition',
            ['target_status' => 'R33_SIGNED', 'reason' => 'Unauthorized attempt'],
            $tenantBHeaders
        );
        self::assertContains($transitionResponse->getStatusCode(), [403, 404]);
        self::assertStringNotContainsString($alphaChecksum, (string) $transitionResponse->getContent());
    }

    public function testMissingTenantIdHeaderIsRejected(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-MISSING-TENANT']),
            [
                'Idempotency-Key' => 'idem-no-tenant-01',
                'X-Tenant-Scopes' => 'r20:f06:execute',
            ]
        );

        self::assertContains($response->getStatusCode(), [400, 422]);
    }

    public function testInvalidTenantIdFormatIsRejected(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-BAD-TENANT']),
            [
                'X-Tenant-Id' => '../admin; DROP TABLE users;--',
                'Idempotency-Key' => 'idem-bad-tenant-01',
                'X-Tenant-Scopes' => 'r20:f06:execute',
            ]
        );

        self::assertContains($response->getStatusCode(), [400, 422]);
    }

    public function testMissingIdempotencyKeyOnExecuteIsRejected(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-MISSING-IDEM']),
            [
                'X-Tenant-Id' => 'tenant-sec-01',
                'X-Tenant-Scopes' => 'r20:f06:execute',
            ]
        );

        self::assertContains($response->getStatusCode(), [400, 422]);
    }

    public function testTamperedCursorOnQueryIsRejected(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/query',
            [
                'limit' => 5,
                'cursor' => 'eyJvZmZzZXQiOjF9.tampered_invalid_hmac_signature',
            ],
            [
                'X-Tenant-Id' => 'tenant-sec-02',
                'X-Tenant-Scopes' => 'r20:f06:query',
            ]
        );

        self::assertContains($response->getStatusCode(), [400, 422]);
    }

    public function testInsufficientScopeReadOnlyOnExecuteIsRejectedWith403(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-READONLY-SCOPE']),
            [
                'X-Tenant-Id' => 'tenant-sec-03',
                'Idempotency-Key' => 'idem-readonly-01',
                'X-Tenant-Scopes' => 'r20:f06:query',
            ]
        );

        $response->assertStatus(403);
    }

    private function ensureStateTableMigrated(): void
    {
        if (Schema::hasTable(self::STATE_TABLE)) {
            return;
        }

        $migrationFiles = glob(database_path('migrations/*invoise_rj_core_f06_state_f06*.php')) ?: [];
        if ($migrationFiles !== []) {
            $migration = require $migrationFiles[0];
            if (is_object($migration) && method_exists($migration, 'up')) {
                $migration->up();
            }
        }
    }
}
