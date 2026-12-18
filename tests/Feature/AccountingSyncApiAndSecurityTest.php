<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\AccountingSyncServiceProvider;
use Core\Accounting\ChecksumChain;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class AccountingSyncApiAndSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
        ]);
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->app->register(AccountingSyncServiceProvider::class);

        Schema::dropIfExists('invoise_rj_core_f08_state_f08');
        /** @var Migration $migration */
        $migration = require base_path('database/migrations/2026_12_18_000008_create_invoise_rj_core_f08_state_f08_table.php');
        $migration->up();
    }

    public function testHealthzEndpointReturnsOkAndFeatureMetadata(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature', 'R20-F08')
            ->assertJsonPath('standalone_mode', true);
    }

    public function testExecuteIdempotencyReplayConflictGetAndStreamProgress(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f08:read,r20:f08:execute',
            'Idempotency-Key' => 'idem-key-001',
        ];
        $payload = $this->validExecutePayload('xero', 'INV-1001');

        $first = $this->postJson(self::BASE_URI . '/execute', $payload, $headers);
        $first->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('data.tenant_id', 'tenant-alpha')
            ->assertJsonPath('data.status', 'SYNCED');

        $stateId = (string) $first->json('data.id');
        $checksum = (string) $first->json('data.audit_checksum');
        $this->assertSame(64, strlen($checksum));

        $replay = $this->postJson(self::BASE_URI . '/execute', $payload, $headers);
        $replay->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('data.id', $stateId)
            ->assertJsonPath('data.audit_checksum', $checksum);

        $conflict = $this->postJson(
            self::BASE_URI . '/execute',
            $this->validExecutePayload('quickbooks', 'INV-DIFFERENT'),
            $headers
        );
        $conflict->assertStatus(409)
            ->assertJsonPath('error', 'IDEMPOTENCY_CONFLICT');

        $readHeaders = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f08:read',
        ];

        $getResponse = $this->getJson(self::BASE_URI . '/' . $stateId, $readHeaders);
        $getResponse->assertStatus(200)
            ->assertJsonPath('data.id', $stateId)
            ->assertJsonPath('data.audit_checksum', $checksum);

        $streamResponse = $this->getJson(self::BASE_URI . '/' . $stateId . '/stream', $readHeaders);
        $streamResponse->assertStatus(200)
            ->assertJsonPath('data.id', $stateId)
            ->assertJsonPath('data.progress_percent', 100)
            ->assertJsonPath('data.completed', true);
    }

    public function testDegradedFallbackUnder500msAndTransitionChecksumChaining(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-beta',
            'X-Tenant-Scopes' => 'r20:f08:read,r20:f08:execute',
            'Idempotency-Key' => 'idem-fallback-001',
        ];

        $payload = $this->validExecutePayload('tally', 'INV-TALLY-500');
        $payload['simulate_sidecar_failure'] = true;

        $startNs = hrtime(true);
        $fallbackResponse = $this->postJson(self::BASE_URI . '/execute', $payload, $headers);
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000;

        $fallbackResponse->assertStatus(201)
            ->assertJsonPath('data.status', 'DEGRADED_FALLBACK')
            ->assertJsonPath('data.payload.degraded_fallback.activated', true)
            ->assertJsonPath('data.payload.degraded_fallback.within_sla_500ms', true);
        $this->assertLessThan(500.0, $elapsedMs);

        $stateId = (string) $fallbackResponse->json('data.id');
        $initialChecksum = (string) $fallbackResponse->json('data.audit_checksum');

        $transitionResponse = $this->postJson(
            self::BASE_URI . '/' . $stateId . '/transition',
            [
                'target_status' => 'SYNCED',
                'reason' => 'Replayed after sidecar recovery',
            ],
            $headers
        );

        $transitionResponse->assertStatus(200)
            ->assertJsonPath('data.status', 'SYNCED')
            ->assertJsonPath('data.previous_checksum', $initialChecksum);

        $chainedChecksum = (string) $transitionResponse->json('data.audit_checksum');
        $this->assertSame(64, strlen($chainedChecksum));
        $this->assertNotSame($initialChecksum, $chainedChecksum);

        /** @var array<string, mixed> $updatedPayload */
        $updatedPayload = (array) $transitionResponse->json('data.payload');
        unset($updatedPayload['cloud_event']);

        $this->assertTrue(
            ChecksumChain::verify(
                $chainedChecksum,
                $initialChecksum,
                'tenant-beta',
                $stateId,
                'SYNCED',
                $updatedPayload
            )
        );
    }

    public function testCrossTenantIdorDeniedWith403OnReadStreamAndTransition(): void
    {
        $ownerHeaders = [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'r20:f08:read,r20:f08:execute',
            'Idempotency-Key' => 'idem-idor-001',
        ];
        $payload = $this->validExecutePayload('quickbooks', 'INV-IDOR-1');
        $payload['simulate_sidecar_failure'] = true;

        $created = $this->postJson(self::BASE_URI . '/execute', $payload, $ownerHeaders);
        $created->assertStatus(201);
        $stateId = (string) $created->json('data.id');

        $attackerHeaders = [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'r20:f08:read,r20:f08:execute',
        ];

        $this->getJson(self::BASE_URI . '/' . $stateId, $attackerHeaders)
            ->assertStatus(403)
            ->assertJsonPath('error', 'CROSS_TENANT_ACCESS_DENIED');

        $this->getJson(self::BASE_URI . '/' . $stateId . '/stream', $attackerHeaders)
            ->assertStatus(403)
            ->assertJsonPath('error', 'CROSS_TENANT_ACCESS_DENIED');

        $this->postJson(
            self::BASE_URI . '/' . $stateId . '/transition',
            ['target_status' => 'SYNCED'],
            $attackerHeaders
        )
            ->assertStatus(403)
            ->assertJsonPath('error', 'CROSS_TENANT_ACCESS_DENIED');
    }

    public function testSecurityHeadersAndReadOnlyScopeEnforcement(): void
    {
        $payload = $this->validExecutePayload('xero', 'INV-SEC-1');

        $this->postJson(self::BASE_URI . '/execute', $payload, [
            'X-Tenant-Scopes' => 'r20:f08:execute',
            'Idempotency-Key' => 'idem-no-tenant',
        ])->assertStatus(400)->assertJsonPath('error', 'INVALID_TENANT_ID');

        $this->postJson(self::BASE_URI . '/execute', $payload, [
            'X-Tenant-Id' => 'bad tenant!@#',
            'X-Tenant-Scopes' => 'r20:f08:execute',
            'Idempotency-Key' => 'idem-bad-tenant',
        ])->assertStatus(400)->assertJsonPath('error', 'INVALID_TENANT_ID');

        $this->postJson(self::BASE_URI . '/execute', $payload, [
            'X-Tenant-Id' => 'tenant-sec',
            'X-Tenant-Scopes' => 'r20:f08:execute',
        ])->assertStatus(400)->assertJsonPath('error', 'MISSING_IDEMPOTENCY_KEY');

        $this->postJson(self::BASE_URI . '/execute', $payload, [
            'X-Tenant-Id' => 'tenant-sec',
            'X-Tenant-Scopes' => 'r20:f08:read',
            'Idempotency-Key' => 'idem-readonly',
        ])->assertStatus(403)->assertJsonPath('error', 'INSUFFICIENT_SCOPE');
    }

    /**
     * @return array<string, mixed>
     */
    private function validExecutePayload(string $provider, string $invoiceNumber): array
    {
        return [
            'provider' => $provider,
            'invoice_number' => $invoiceNumber,
            'issue_date' => '2026-12-18',
            'due_date' => '2027-01-17',
            'currency' => 'USD',
            'customer_name' => 'Meridian Enterprise Corp',
            'lines' => [
                [
                    'description' => 'Accounting Sync Service',
                    'account_code' => '400',
                    'quantity' => 1,
                    'unit_amount' => 250.0,
                    'tax_rate' => 18.0,
                ],
            ],
        ];
    }
}
