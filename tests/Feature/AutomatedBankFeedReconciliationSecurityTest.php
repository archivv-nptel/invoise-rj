<?php

declare(strict_types=1);

namespace Tests\Feature;

use Tests\TestCase;

final class AutomatedBankFeedReconciliationSecurityTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (!\Illuminate\Support\Facades\Schema::hasTable('invoise_rj_core_f07_state_f07')) {
            $files = glob(database_path('migrations/*invoise_rj_core_f07_state_f07*.php')) ?: [];
            if ($files !== []) {
                $migration = require $files[0];
                if (is_object($migration) && method_exists($migration, 'up')) {
                    $migration->up();
                }
            }
        }
        \Illuminate\Support\Facades\DB::table('invoise_rj_core_f07_state_f07')->delete();
    }

    private const BASE_URI = '/api/v2/invoise_rj/automated-bank-feed-reconciliation';

    /**
     * @return array<string, mixed>
     */
    private function executePayload(): array
    {
        return [
            'bank_account_id' => 'ACCT-01',
            'currency' => 'USD',
            'target' => 'einvoice-svc',
            'transactions' => [
                [
                    'id' => 'TX-1',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'reference' => 'INV-1001',
                    'booked_at' => '2026-12-15',
                ],
            ],
            'invoices' => [
                [
                    'id' => 'INV-ID-1',
                    'invoice_number' => 'INV-1001',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'issued_at' => '2026-12-10',
                ],
            ],
        ];
    }

    public function testCrossTenantIdorBlockedOnReadStreamAndTransition(): void
    {
        $created = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-owner-a',
            'X-Tenant-Scopes' => 'r20:f07:execute r20:f07:read',
            'Idempotency-Key' => 'idem-sec-idor-001',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');

        $otherTenantHeaders = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-attacker-b',
            'X-Tenant-Scopes' => 'r20:f07:execute r20:f07:read',
        ];

        $readResponse = $this->withHeaders($otherTenantHeaders)
            ->getJson(self::BASE_URI . '/' . $recordId);
        self::assertContains($readResponse->getStatusCode(), [403, 404]);

        $streamResponse = $this->withHeaders($otherTenantHeaders)
            ->get(self::BASE_URI . '/' . $recordId . '/stream');
        self::assertContains($streamResponse->getStatusCode(), [403, 404]);

        $transitionResponse = $this->withHeaders($otherTenantHeaders)
            ->postJson(self::BASE_URI . '/' . $recordId . '/transition', [
                'target_status' => 'RECONCILED',
            ]);
        self::assertContains($transitionResponse->getStatusCode(), [403, 404]);
    }

    public function testMissingAndInvalidTenantIdAreRejected(): void
    {
        $missingTenant = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Scopes' => 'r20:f07:execute r20:f07:read',
            'Idempotency-Key' => 'idem-sec-no-tenant',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());

        self::assertContains($missingTenant->getStatusCode(), [400, 401, 403, 422]);

        $invalidTenant = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => '../invalid tenant!!',
            'X-Tenant-Scopes' => 'r20:f07:execute r20:f07:read',
            'Idempotency-Key' => 'idem-sec-bad-tenant',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());

        self::assertContains($invalidTenant->getStatusCode(), [400, 401, 403, 422]);
    }

    public function testMissingIdempotencyKeyIsRejectedOnExecute(): void
    {
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-sec-a',
            'X-Tenant-Scopes' => 'r20:f07:execute r20:f07:read',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());

        self::assertContains($response->getStatusCode(), [400, 422]);
    }

    public function testReadOnlyScopeReturns403OnExecute(): void
    {
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => 'tenant-sec-a',
            'X-Tenant-Scopes' => 'r20:f07:read',
            'Idempotency-Key' => 'idem-sec-readonly',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $response->assertStatus(403);
    }
}
