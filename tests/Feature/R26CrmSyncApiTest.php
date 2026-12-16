<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class R26CrmSyncApiTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync';
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const CLOUD_EVENT_TYPE = 'com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1';
    private const WEBHOOK_SECRET = 'r26-feature-test-webhook-secret';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        config()->set('r26_crm_sync.webhook_secret', self::WEBHOOK_SECRET);
        config()->set('r26_crm_sync.mode', 'standalone_l1');

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_16_000003_create_invoise_rj_core_f04_state_f04_table.php');
        if (is_object($migration) && method_exists($migration, 'up')) {
            $migration->up();
        }
    }

    public function testExecute201Replay200Conflict409Show200AndTransitionLifecycle(): void
    {
        $payload = $this->validExecutePayload('DL-API-1001');
        $headers = $this->tenantHeaders('tenant-alpha', 'crm_sync_operator', 'idem-api-1001');

        // 1. Execute -> 201 Created (with metadata: null)
        $executeResponse = $this->postJson(self::BASE_URI, $payload, $headers);
        $executeResponse->assertStatus(201);
        $executeResponse->assertJsonPath('schema_version', self::SCHEMA_VERSION);
        $executeResponse->assertJsonPath('replayed', false);

        $executionId = (string) $executeResponse->json('execution_id');
        $this->assertNotSame('', $executionId);
        $this->assertSame(1, (int) $executeResponse->json('version'));

        // 2. Idempotent Replay -> 200 OK with identical execution_id
        $replayResponse = $this->postJson(self::BASE_URI, $payload, $headers);
        $replayResponse->assertStatus(200);
        $replayResponse->assertJsonPath('execution_id', $executionId);
        $replayResponse->assertJsonPath('replayed', true);

        // 3. Idempotency Conflict -> 409 Conflict when payload is mutated under same key
        $mutatedPayload = $payload;
        $mutatedPayload['customer_name'] = 'Mutated Account Name Corp';
        $conflictResponse = $this->postJson(self::BASE_URI, $mutatedPayload, $headers);
        $conflictResponse->assertStatus(409);
        $conflictResponse->assertJsonPath('error_code', 'IDEMPOTENCY_CONFLICT');

        // 4. Show -> 200 OK
        $showResponse = $this->getJson(
            self::BASE_URI . '/' . $executionId,
            $this->tenantHeaders('tenant-alpha', 'viewer')
        );
        $showResponse->assertStatus(200);
        $showResponse->assertJsonPath('execution_id', $executionId);
        $showResponse->assertJsonPath('schema_version', self::SCHEMA_VERSION);

        // 5. Transition -> 200 OK (version 1 -> 2)
        $transitionResponse = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'APPROVED',
                'expected_version' => 1,
                'reason' => 'Finance verified deal totals',
            ],
            $this->tenantHeaders('tenant-alpha', 'crm_sync_operator', 'idem-trans-1001')
        );
        $transitionResponse->assertStatus(200);
        $transitionResponse->assertJsonPath('status', 'APPROVED');
        $transitionResponse->assertJsonPath('version', 2);

        // 6. Stale Version Transition -> 409 Conflict
        $staleResponse = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'COMPLETED',
                'expected_version' => 1,
                'reason' => 'Stale concurrent update',
            ],
            $this->tenantHeaders('tenant-alpha', 'crm_sync_operator', 'idem-trans-stale-1001')
        );
        $staleResponse->assertStatus(409);
        $staleResponse->assertJsonPath('error_code', 'OPTIMISTIC_LOCK_CONFLICT');
    }

    public function testSseStreamReturns200WithCloudEventsEnvelope(): void
    {
        $payload = $this->validExecutePayload('DL-API-SSE-2001');
        $createResponse = $this->postJson(
            self::BASE_URI,
            $payload,
            $this->tenantHeaders('tenant-alpha', 'crm_sync_operator', 'idem-sse-2001')
        );
        $createResponse->assertStatus(201);
        $executionId = (string) $createResponse->json('execution_id');

        $streamResponse = $this->get(
            self::BASE_URI . '/' . $executionId . '/stream',
            $this->tenantHeaders('tenant-alpha', 'viewer')
        );

        $streamResponse->assertStatus(200);
        $contentType = (string) $streamResponse->headers->get('Content-Type');
        $this->assertStringContainsString('text/event-stream', $contentType);

        $body = $streamResponse->streamedContent();
        $this->assertStringContainsString(self::CLOUD_EVENT_TYPE, $body);
        $this->assertStringContainsString($executionId, $body);
    }

    public function testSignedWebhookReturns201AndBadSignatureReturns401(): void
    {
        $payload = $this->validExecutePayload('DL-API-HOOK-3001');
        $rawBody = json_encode($payload, JSON_THROW_ON_ERROR);
        $validSig = 'sha256=' . hash_hmac('sha256', $rawBody, self::WEBHOOK_SECRET);

        $okResponse = $this->call(
            'POST',
            self::BASE_URI . '/webhook',
            [],
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_TENANT_ID' => 'tenant-alpha',
                'HTTP_X_ACTOR_ROLE' => 'crm_sync_operator',
                'HTTP_IDEMPOTENCY_KEY' => 'idem-hook-3001',
                'HTTP_X_R26_SIGNATURE' => $validSig,
            ],
            $rawBody
        );
        $okResponse->assertStatus(201);
        $okResponse->assertJsonPath('schema_version', self::SCHEMA_VERSION);

        $badResponse = $this->call(
            'POST',
            self::BASE_URI . '/webhook',
            [],
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_TENANT_ID' => 'tenant-alpha',
                'HTTP_X_ACTOR_ROLE' => 'crm_sync_operator',
                'HTTP_IDEMPOTENCY_KEY' => 'idem-hook-3001-bad',
                'HTTP_X_R26_SIGNATURE' => 'sha256=' . str_repeat('0', 64),
            ],
            $rawBody
        );
        $badResponse->assertStatus(401);
    }

    public function testHealthzReturns200(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');
        $response->assertStatus(200);
        $response->assertJsonPath('schema_version', self::SCHEMA_VERSION);
        $response->assertJsonPath('feature_id', 'R20-F04');
    }

    public function testInvalidSchemaVersionReturns422(): void
    {
        $payload = $this->validExecutePayload('DL-API-BAD-SCHEMA');
        $payload['schema_version'] = 'invalid.v99';

        $response = $this->postJson(
            self::BASE_URI,
            $payload,
            $this->tenantHeaders('tenant-alpha', 'crm_sync_operator', 'idem-bad-schema')
        );
        $response->assertStatus(422);
    }

    /**
     * @return array<string, string>
     */
    private function tenantHeaders(string $tenantId, string $role, ?string $idempotencyKey = null): array
    {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $role,
            'X-Zed-Token' => 'zed_v1_validtoken001',
            'Accept' => 'application/json',
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    /**
     * @return array<string, mixed>
     */
    private function validExecutePayload(string $dealId): array
    {
        return [
            'schema_version' => self::SCHEMA_VERSION,
            'deal_id' => $dealId,
            'crm_provider' => 'salesforce',
            'deal_name' => 'Enterprise CRM Sync Deal',
            'deal_stage' => 'closed_won',
            'customer_name' => 'Acme Global Logistics Inc.',
            'customer_email' => 'ap@acme-logistics.example.com',
            'currency' => 'USD',
            'tax_rate_pct' => '8.25',
            'payment_terms_days' => 30,
            'source_text' => sprintf(
                'Deal %s for Acme Global Logistics Inc. (ap@acme-logistics.example.com). 2 Enterprise Seats @ 500.00 USD. Tax 8.25%%. Net 30.',
                $dealId
            ),
            'line_items' => [
                [
                    'description' => 'Enterprise Seats',
                    'quantity' => '2',
                    'unit_price' => '500.00',
                ],
            ],
            'metadata' => null,
        ];
    }
}
