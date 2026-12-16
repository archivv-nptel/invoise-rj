<?php

declare(strict_types=1);

namespace Tests\Feature;

use Tests\TestCase;

final class AutomatedBankFeedReconciliationApiTest extends TestCase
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
    private const TENANT_ID = 'tenant-r20-f07-api';
    private const EVENT_TYPE = 'com.meridian.r20.automated_bank_feed_reconciliation.v1';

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

    /**
     * @return array<string, string>
     */
    private function authHeaders(string $scopes = 'r20:f07:execute r20:f07:read', ?string $idempotencyKey = null): array
    {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => self::TENANT_ID,
            'X-Scopes' => $scopes,
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    public function testHealthzReturnsHealthyStatus(): void
    {
        $response = $this->withHeaders($this->authHeaders('r20:f07:read'))
            ->getJson(self::BASE_URI . '/healthz');

        $response->assertOk();
    }

    public function testExecuteReturns201AndIdempotentReplayReturns200(): void
    {
        $idempotencyKey = 'idem-api-exec-001';

        $created = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read', $idempotencyKey))
            ->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $created->assertStatus(201);
        $created->assertJsonPath('status_code', 201);
        $created->assertJsonPath('replayed', false);
        $created->assertJsonPath('record.tenant_id', self::TENANT_ID);
        $created->assertJsonPath('event.type', self::EVENT_TYPE);
        $created->assertJsonStructure([
            'status_code',
            'replayed',
            'degraded',
            'error_code',
            'record' => ['id', 'tenant_id', 'status', 'audit_checksum'],
            'reconciliation',
            'event' => ['type'],
            'telemetry',
        ]);

        $recordId = $created->json('record.id');
        $checksum = $created->json('record.audit_checksum');
        self::assertNotEmpty($recordId);
        self::assertNotEmpty($checksum);

        $replayed = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read', $idempotencyKey))
            ->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $replayed->assertStatus(200);
        $replayed->assertJsonPath('status_code', 200);
        $replayed->assertJsonPath('replayed', true);
        $replayed->assertJsonPath('record.id', $recordId);
        $replayed->assertJsonPath('record.audit_checksum', $checksum);
    }

    public function testScheduleAndDispatchProcessQueuedReconciliation(): void
    {
        $scheduled = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read', 'idem-api-sched-001'))
            ->postJson(self::BASE_URI . '/schedule', $this->executePayload());

        self::assertContains($scheduled->getStatusCode(), [200, 201, 202]);

        $dispatched = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read'))
            ->postJson(self::BASE_URI . '/dispatch', ['batch_limit' => 100]);

        $dispatched->assertOk();
    }

    public function testShowReturnsReconciliationRecordById(): void
    {
        $created = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read', 'idem-api-get-001'))
            ->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');

        $fetched = $this->withHeaders($this->authHeaders('r20:f07:read'))
            ->getJson(self::BASE_URI . '/' . $recordId);

        $fetched->assertOk();
        $fetched->assertJsonPath('id', $recordId);
        $fetched->assertJsonPath('tenant_id', self::TENANT_ID);
    }

    public function testStreamReaches100PercentCompletion(): void
    {
        $created = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read', 'idem-api-stream-001'))
            ->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');

        $streamResponse = $this->withHeaders($this->authHeaders('r20:f07:read'))
            ->get(self::BASE_URI . '/' . $recordId . '/stream');

        $streamResponse->assertOk();

        $body = $streamResponse->baseResponse instanceof \Symfony\Component\HttpFoundation\StreamedResponse
            ? $streamResponse->streamedContent()
            : (string) $streamResponse->getContent();

        self::assertStringContainsString('100', $body);
    }

    public function testTransitionChainsAuditChecksum(): void
    {
        $created = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read', 'idem-api-trans-001'))
            ->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');
        $initialChecksum = (string) $created->json('record.audit_checksum');

        $row = \Illuminate\Support\Facades\DB::table('invoise_rj_core_f07_state_f07')->where('id', $recordId)->first();
        $decodedPayload = json_decode((string) ($row->payload_json ?? '{}'), true);
        if (is_array($decodedPayload)) {
            $decodedPayload['status'] = 'RECONCILING';
        }
        \Illuminate\Support\Facades\DB::table('invoise_rj_core_f07_state_f07')
            ->where('id', $recordId)
            ->update([
                'status' => 'RECONCILING',
                'payload_json' => json_encode($decodedPayload, JSON_THROW_ON_ERROR),
            ]);

        $transitioned = $this->withHeaders($this->authHeaders('r20:f07:execute r20:f07:read'))
            ->postJson(self::BASE_URI . '/' . $recordId . '/transition', [
                'target_status' => 'RECONCILED',
                'reason' => 'Automated ledger reconciliation confirmed',
            ]);

        $transitioned->assertOk();
        $nextChecksum = (string) $transitioned->json('record.audit_checksum');

        self::assertNotEmpty($nextChecksum);
        self::assertNotSame($initialChecksum, $nextChecksum);
    }
}
