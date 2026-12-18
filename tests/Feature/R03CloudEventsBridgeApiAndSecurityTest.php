<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\R03CloudEventsBridgeServiceProvider;
use Illuminate\Support\Facades\DB;
use Integrations\N8n\CloudEventSigner;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeSchema;
use Integrations\N8n\TenantAuthorizer;
use Tests\TestCase;

final class R03CloudEventsBridgeApiAndSecurityTest extends TestCase
{
    private const BASE_URL = '/api/v2/invoise_rj/r03-cloudevents-durable-workflow-bridge';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_18_000013_create_invoise_rj_cloudevents_outbox_f13_table.php');
        $migration->up();

        $this->app->register(R03CloudEventsBridgeServiceProvider::class);
    }

    public function test_healthz_returns_ok_with_own05_metadata(): void
    {
        $response = $this->getJson(self::BASE_URL . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature_id', 'R20-F13')
            ->assertJsonPath('contract.contract_id', R03CloudEventsDurableWorkflowBridgeSchema::CONTRACT_ID)
            ->assertJsonPath('contract.contract_schema', R03CloudEventsDurableWorkflowBridgeSchema::CONTRACT_SCHEMA);
    }

    public function test_enqueue_under_50ms_idempotency_replay_conflict_poll_and_get_by_id(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ . ',' . TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-invoice-paid-1001',
        ];

        $payload = [
            'workflow_key' => 'invoice.paid.sync',
            'subject' => 'invoice/inv_1001',
            'data' => [
                'invoice_id' => 'inv_1001',
                'amount_cents' => 45000,
                'currency' => 'USD',
            ],
            'target_url' => 'https://workflows.meridian.example/n8n/invoice-paid',
        ];

        // 1. Initial enqueue -> 201 + <50ms SLA
        $startedAt = hrtime(true);
        $enqueueResponse = $this->postJson(self::BASE_URL . '/events', $payload, $headers);
        $wallMs = (hrtime(true) - $startedAt) / 1_000_000;

        $enqueueResponse->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('event.tenant_id', 'tenant-alpha')
            ->assertJsonPath('event.status', 'pending')
            ->assertJsonPath('event.signature_valid', true)
            ->assertJsonPath('event.cloudevent.specversion', '1.0')
            ->assertJsonPath('event.cloudevent.type', CloudEventSigner::EVENT_TYPE)
            ->assertJsonPath('event.cloudevent.source', CloudEventSigner::EVENT_SOURCE);

        $eventId = (string) $enqueueResponse->json('event.id');
        $initialChecksum = (string) $enqueueResponse->json('event.audit_checksum');
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $initialChecksum);
        self::assertLessThan(50.0, (float) $enqueueResponse->json('enqueue_latency_ms'));
        self::assertLessThan(500.0, $wallMs);

        // 2. Idempotent replay with same key + same payload -> 200
        $replayResponse = $this->postJson(self::BASE_URL . '/events', $payload, $headers);
        $replayResponse->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('event.id', $eventId);

        // 3. Idempotency conflict with same key + different payload -> 409
        $conflictPayload = $payload;
        $conflictPayload['data']['amount_cents'] = 99999;
        $conflictResponse = $this->postJson(self::BASE_URL . '/events', $conflictPayload, $headers);
        $conflictResponse->assertStatus(409)
            ->assertJsonPath('error.code', 'IDEMPOTENCY_PAYLOAD_CONFLICT');

        // 4. Poll outbox -> delivers event and advances checksum chain
        $pollResponse = $this->postJson(self::BASE_URL . '/outbox/poll', ['batch_size' => 10], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
        ]);

        $pollResponse->assertStatus(200)
            ->assertJsonPath('degraded', false)
            ->assertJsonPath('summary.processed', 1)
            ->assertJsonPath('summary.delivered', 1)
            ->assertJsonPath('events.0.id', $eventId)
            ->assertJsonPath('events.0.status', 'delivered');

        $deliveredChecksum = (string) $pollResponse->json('events.0.audit_checksum');
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $deliveredChecksum);
        self::assertNotSame($initialChecksum, $deliveredChecksum);

        // 5. Get by ID as owning tenant with read scope -> 200
        $getResponse = $this->getJson(self::BASE_URL . '/' . $eventId, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);

        $getResponse->assertStatus(200)
            ->assertJsonPath('event.id', $eventId)
            ->assertJsonPath('event.status', 'delivered')
            ->assertJsonPath('event.signature_valid', true);
    }

    public function test_cross_tenant_idor_missing_or_invalid_tenant_and_read_only_scope_denied(): void
    {
        // Enqueue an event for tenant-alpha
        $enqueue = $this->postJson(self::BASE_URL . '/events', [
            'workflow_key' => 'invoice.created.sync',
            'subject' => 'invoice/inv_2002',
            'data' => ['invoice_id' => 'inv_2002'],
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-idor-2002',
        ]);
        $enqueue->assertStatus(201);
        $eventId = (string) $enqueue->json('event.id');

        // Cross-tenant IDOR attempt by tenant-beta -> 403
        $idorResponse = $this->getJson(self::BASE_URL . '/' . $eventId, [
            'X-Tenant-Id' => 'tenant-beta',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $idorResponse->assertStatus(403)
            ->assertJsonPath('error.code', 'CROSS_TENANT_IDOR_DENIED');

        // Missing X-Tenant-Id -> 401
        $missingTenant = $this->getJson(self::BASE_URL . '/' . $eventId, [
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $missingTenant->assertStatus(401)
            ->assertJsonPath('error.code', 'TENANT_REQUIRED');

        // Invalid X-Tenant-Id -> 403
        $invalidTenant = $this->getJson(self::BASE_URL . '/' . $eventId, [
            'X-Tenant-Id' => '../invalid tenant!!',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $invalidTenant->assertStatus(403)
            ->assertJsonPath('error.code', 'INVALID_TENANT_ID');

        // Read-only scope trying to enqueue -> 403
        $readOnlyEnqueue = $this->postJson(self::BASE_URL . '/events', [
            'workflow_key' => 'invoice.created.sync',
            'subject' => 'invoice/inv_2003',
            'data' => ['invoice_id' => 'inv_2003'],
        ], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
            'Idempotency-Key' => 'idem-readonly-2003',
        ]);
        $readOnlyEnqueue->assertStatus(403)
            ->assertJsonPath('error.code', 'INSUFFICIENT_SCOPE');

        // Read-only scope trying to poll -> 403
        $readOnlyPoll = $this->postJson(self::BASE_URL . '/outbox/poll', [], [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_READ,
        ]);
        $readOnlyPoll->assertStatus(403)
            ->assertJsonPath('error.code', 'INSUFFICIENT_SCOPE');
    }

    public function test_degraded_fallback_completes_under_500ms_and_retains_outbox(): void
    {
        $this->postJson(self::BASE_URL . '/events', [
            'workflow_key' => 'invoice.overdue.notify',
            'subject' => 'invoice/inv_3003',
            'data' => ['invoice_id' => 'inv_3003'],
        ], [
            'X-Tenant-Id' => 'tenant-gamma',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
            'Idempotency-Key' => 'idem-degraded-3003',
        ])->assertStatus(201);

        $startedAt = hrtime(true);
        $degradedResponse = $this->postJson(self::BASE_URL . '/outbox/poll', [
            'force_degraded' => true,
        ], [
            'X-Tenant-Id' => 'tenant-gamma',
            'X-Tenant-Scopes' => TenantAuthorizer::SCOPE_EXECUTE,
        ]);
        $wallMs = (hrtime(true) - $startedAt) / 1_000_000;

        $degradedResponse->assertStatus(200)
            ->assertJsonPath('degraded', true)
            ->assertJsonPath('fallback_mode', 'durable_outbox_hold')
            ->assertJsonPath('queued_count', 1)
            ->assertJsonPath('degraded_sla_met', true);

        self::assertLessThan(500.0, (float) $degradedResponse->json('latency_ms'));
        self::assertLessThan(500.0, $wallMs);
    }
}
