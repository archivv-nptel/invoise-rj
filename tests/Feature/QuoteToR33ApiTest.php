<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class QuoteToR33ApiTest extends TestCase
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
            'quote_id' => 'Q-2026-0001',
            'client_id' => 'CLIENT-ACME-01',
            'currency' => 'USD',
            'r33_signer_email' => 'signer@acme.example.com',
            'line_items' => [
                ['description' => 'Annual Subscription', 'quantity' => 2, 'unit_price' => 625.00, 'tax_rate' => 10.0],
            ],
        ], $overrides);
    }

    public function testHealthzReturns200(): void
    {
        $response = $this->getJson(self::BASE_URL . '/healthz');

        $response->assertStatus(200);
        $response->assertJsonStructure(['status', 'service', 'adapter', 'feature_flags', 'telemetry']);
    }

    public function testExecuteCreatesWorkflowRecordWithAuditChecksumQueryPlanAndCloudEvent(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload([
                'filters' => ['status' => 'SENT', 'signature_status' => 'SIGNED'],
            ]),
            [
                'X-Tenant-Id' => 'tenant-acme-01',
                'Idempotency-Key' => 'idem-exec-0001',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
                'X-Correlation-Id' => 'corr-api-exec-0001',
            ]
        );

        $response->assertStatus(201);
        $response->assertJsonStructure([
            'status_code',
            'replayed',
            'degraded',
            'record' => ['id', 'tenant_id', 'status', 'audit_checksum'],
            'query_plan',
            'federated_results',
            'pagination',
            'event' => ['type', 'specversion'],
        ]);

        self::assertSame(
            'com.meridian.r20.quote_to_r33_signature_to_invoice.v1',
            $response->json('event.type')
        );
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $response->json('record.audit_checksum'));
    }

    public function testIdempotentReplayReturns200WithReplayedTrueAndIdenticalIdAndChecksum(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-acme-02',
            'Idempotency-Key' => 'idem-replay-0001',
            'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
            'X-Correlation-Id' => 'corr-replay-0001',
        ];
        $payload = $this->validExecutePayload(['quote_id' => 'Q-2026-0002']);

        $first = $this->postJson(self::BASE_URL . '/execute', $payload, $headers);
        $first->assertStatus(201);

        $second = $this->postJson(self::BASE_URL . '/execute', $payload, $headers);
        $second->assertStatus(200);
        self::assertTrue((bool) $second->json('replayed'));
        self::assertSame($first->json('record.id'), $second->json('record.id'));
        self::assertSame($first->json('record.audit_checksum'), $second->json('record.audit_checksum'));
    }

    public function testQueryReturnsFederatedRrfResultsAndPagination(): void
    {
        $response = $this->postJson(
            self::BASE_URL . '/query',
            [
                'limit' => 2,
                'query_text' => 'enterprise',
                'filters' => ['status' => 'SENT', 'signature_status' => 'SIGNED'],
            ],
            [
                'X-Tenant-Id' => 'tenant-acme-03',
                'X-Tenant-Scopes' => 'r20:f06:query',
                'X-Correlation-Id' => 'corr-query-0001',
            ]
        );

        $response->assertStatus(200);
        $response->assertJsonStructure([
            'query_plan',
            'federated_results',
            'pagination' => ['limit', 'has_more', 'next_cursor'],
        ]);
        self::assertNotEmpty($response->json('federated_results'));
    }

    public function testGetByIdReturns200ForOwningTenant(): void
    {
        $created = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-2026-0004']),
            [
                'X-Tenant-Id' => 'tenant-owner-04',
                'Idempotency-Key' => 'idem-get-0004',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
            ]
        );
        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');

        $fetched = $this->getJson(
            self::BASE_URL . '/' . $recordId,
            [
                'X-Tenant-Id' => 'tenant-owner-04',
                'X-Tenant-Scopes' => 'r20:f06:query',
            ]
        );

        $fetched->assertStatus(200);
        self::assertSame($recordId, $fetched->json('id'));
        self::assertSame($created->json('record.audit_checksum'), $fetched->json('audit_checksum'));
    }

    public function testStreamReturns200WithProgressChunksReaching100Percent(): void
    {
        $created = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-2026-0005']),
            [
                'X-Tenant-Id' => 'tenant-stream-05',
                'Idempotency-Key' => 'idem-stream-0005',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
            ]
        );
        $created->assertStatus(201);
        $recordId = (string) $created->json('record.id');

        $streamResponse = $this->getJson(
            self::BASE_URL . '/' . $recordId . '/stream',
            [
                'X-Tenant-Id' => 'tenant-stream-05',
                'X-Tenant-Scopes' => 'r20:f06:query',
            ]
        );

        $streamResponse->assertStatus(200);
        $chunks = $streamResponse->json('chunks');
        self::assertIsArray($chunks);
        self::assertNotEmpty($chunks);
        self::assertSame(100, end($chunks)['progress']);
    }

    public function testTransitionAdvancesStatusAndUpdatesChainedAuditChecksum(): void
    {
        $created = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload(['quote_id' => 'Q-2026-0006']),
            [
                'X-Tenant-Id' => 'tenant-trans-06',
                'Idempotency-Key' => 'idem-trans-0006',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
            ]
        );
        $created->assertStatus(201);

        $recordId = (string) $created->json('record.id');
        $initialChecksum = (string) $created->json('record.audit_checksum');
        $initialStatus = (string) $created->json('record.status');

        $transitioned = $this->postJson(
            self::BASE_URL . '/' . $recordId . '/transition',
            [
                'target_status' => 'R33_SIGNED',
                'r33_signature_hash' => str_repeat('a', 64),
                'reason' => 'R33 signature verified',
            ],
            [
                'X-Tenant-Id' => 'tenant-trans-06',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
                'X-Correlation-Id' => 'corr-trans-0006',
            ]
        );

        $transitioned->assertStatus(200);
        $nextChecksum = (string) $transitioned->json('record.audit_checksum');
        $nextStatus = (string) $transitioned->json('record.status');

        self::assertSame('R33_SIGNED', $nextStatus);
        self::assertNotSame($initialStatus, $nextStatus);
        self::assertNotSame($initialChecksum, $nextChecksum);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $nextChecksum);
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
