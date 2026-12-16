<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

final class TsBillingMeteringApiTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/ts-billing-metering-sidecar-api';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
        ]);
        DB::purge('sqlite');
        DB::setDefaultConnection('sqlite');

        Schema::connection('sqlite')->dropIfExists('invoise_rj_core_f01_state_f01');
        $migration = require base_path('database/migrations/2026_12_15_000001_create_invoise_rj_core_f01_state_f01_table.php');
        $migration->up();
    }

    private function validPayload(array $overrides = []): array
    {
        return array_replace_recursive([
            'schema_version' => TsBillingMeteringSidecarApiSchema::SCHEMA_VERSION,
            'billing_period' => '2026-12',
            'currency' => 'USD',
            'tax_rate_bps' => 500,
            'metering_events' => [
                [
                    'event_id' => 'evt-http-001',
                    'metric_key' => 'invoice_rendered',
                    'quantity' => 20,
                    'unit_price_minor' => 100,
                ],
            ],
        ], $overrides);
    }

    private function authHeaders(
        string $tenantId = 'tenant-alpha',
        string $role = 'billing_operator',
        ?string $idempotencyKey = 'idem-api-001',
        string $correlationId = 'corr-api-001',
        string $zedToken = 'zt_v1_abcdef0123456789'
    ): array {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $role,
            'X-Correlation-Id' => $correlationId,
            'ZedToken' => $zedToken,
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    public function test_healthz_endpoint_returns_200_with_r20_f01_metadata(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200);
        $data = $response->json();
        $this->assertIsArray($data);
        $this->assertStringContainsString('R20-F01', json_encode($data));
    }

    public function test_post_executes_pipeline_persists_state_and_echoes_headers(): void
    {
        $response = $this->withHeaders($this->authHeaders())->postJson(self::BASE_URI, $this->validPayload());

        $response->assertStatus(201);
        $response->assertHeader('X-Correlation-Id', 'corr-api-001');
        $response->assertHeader('ZedToken', 'zt_v1_abcdef0123456789');

        $body = $response->json();
        $this->assertNotEmpty($body['execution_id']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $body['audit_checksum']);

        $this->assertSame(
            1,
            DB::connection('sqlite')->table('invoise_rj_core_f01_state_f01')->count()
        );
    }

    public function test_idempotency_replay_returns_200_without_creating_duplicate_row(): void
    {
        $payload = $this->validPayload();
        $headers = $this->authHeaders('tenant-alpha', 'billing_operator', 'idem-replay-001');

        $first = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $first->assertStatus(201);

        $second = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $second->assertStatus(200);
        $second->assertJsonPath('replayed', true);
        $this->assertSame($first->json('execution_id'), $second->json('execution_id'));
        $this->assertSame($first->json('audit_checksum'), $second->json('audit_checksum'));

        $this->assertSame(
            1,
            DB::connection('sqlite')->table('invoise_rj_core_f01_state_f01')->count()
        );
    }

    public function test_idempotency_conflict_with_different_payload_returns_409(): void
    {
        $headers = $this->authHeaders('tenant-alpha', 'billing_operator', 'idem-conflict-001');

        $first = $this->withHeaders($headers)->postJson(self::BASE_URI, $this->validPayload());
        $first->assertStatus(201);

        $mutatedPayload = $this->validPayload(['currency' => 'EUR']);
        $conflict = $this->withHeaders($headers)->postJson(self::BASE_URI, $mutatedPayload);
        $conflict->assertStatus(409);
        $this->assertStringContainsString('IDEMPOTENCY_CONFLICT', json_encode($conflict->json()));
    }

    public function test_same_idempotency_key_across_different_tenants_creates_isolated_records(): void
    {
        $payload = $this->validPayload();

        $resA = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_operator', 'shared-key-001'))
            ->postJson(self::BASE_URI, $payload);
        $resA->assertStatus(201);

        $resB = $this->withHeaders($this->authHeaders('tenant-beta', 'billing_operator', 'shared-key-001'))
            ->postJson(self::BASE_URI, $payload);
        $resB->assertStatus(201);

        $this->assertNotSame($resA->json('execution_id'), $resB->json('execution_id'));
        $this->assertSame(
            2,
            DB::connection('sqlite')->table('invoise_rj_core_f01_state_f01')->count()
        );
    }

    public function test_get_execution_returns_persisted_state(): void
    {
        $created = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_operator', 'idem-get-001'))
            ->postJson(self::BASE_URI, $this->validPayload());
        $created->assertStatus(201);
        $executionId = $created->json('execution_id');

        $fetched = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_reader', null))
            ->getJson(self::BASE_URI . '/' . $executionId);
        $fetched->assertStatus(200);
        $this->assertSame($executionId, $fetched->json('execution_id'));
        $this->assertSame($created->json('audit_checksum'), $fetched->json('audit_checksum'));
    }

    public function test_transitions_advance_state_chain_checksum_and_reject_invalid_transition(): void
    {
        $created = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_operator', 'idem-trans-001'))
            ->postJson(self::BASE_URI, $this->validPayload());
        $created->assertStatus(201);
        $executionId = $created->json('execution_id');
        $initialChecksum = $created->json('audit_checksum');

        $completed = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_operator', null))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transitions', [
                'schema_version' => 'internal.core.v1',
                'target_status' => 'COMPLETED',
                'expected_version' => 1,
                'reason' => 'ledger_reconciled',
            ]);
        $completed->assertStatus(200);
        $this->assertSame('COMPLETED', $completed->json('status'));
        $this->assertSame(2, $completed->json('version'));
        $this->assertNotSame($initialChecksum, $completed->json('audit_checksum'));
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $completed->json('audit_checksum'));

        // Reject invalid transition COMPLETED -> METERING with 409
        $invalid = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_operator', null))
            ->postJson(self::BASE_URI . '/' . $executionId . '/transitions', [
                'schema_version' => 'internal.core.v1',
                'target_status' => 'METERING',
                'expected_version' => 2,
            ]);
        $invalid->assertStatus(409);
    }

    public function test_stream_endpoint_returns_text_event_stream_with_cloudevents(): void
    {
        $created = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_operator', 'idem-stream-001'))
            ->postJson(self::BASE_URI, $this->validPayload());
        $created->assertStatus(201);
        $executionId = $created->json('execution_id');

        $stream = $this->withHeaders($this->authHeaders('tenant-alpha', 'billing_reader', null))
            ->get(self::BASE_URI . '/' . $executionId . '/stream');
        $stream->assertStatus(200);
        $this->assertStringContainsString('text/event-stream', (string) $stream->headers->get('Content-Type'));

        $content = method_exists($stream, 'streamedContent')
            ? $stream->streamedContent()
            : $stream->getContent();
        if ($content === '' || $content === false) {
            $content = (string) $stream->getContent();
        }

        $this->assertStringContainsString('event:', $content);
        $this->assertStringContainsString('data:', $content);
        $this->assertStringContainsString(TsBillingMeteringSidecarApiSchema::EVENT_TYPE, $content);
    }
}
