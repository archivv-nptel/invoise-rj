<?php

declare(strict_types=1);

namespace Tests\Production\Batch5;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch5\Controllers\F22CrdtCollabController;
use App\Production\Batch5\Repositories\F22CrdtCollabRepository;
use App\Production\Batch5\Services\F22CrdtCollabService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F22CrdtCollabTest extends TestCase
{
    private Capsule $capsule;
    private F22CrdtCollabController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f22_alpha_secret_0001';
    private string $betaKey = 'inv_test_f22_beta_secret_0002';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch5-f22-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('f', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();
        $schema->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64)->index();
            $table->string('actor_id', 64);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });
        $schema->create('invoise_rj_collab_crdt_snapshots_f22', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('converged');
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('deleted_at')->nullable();
            $table->timestamps();
            $table->unique(['tenant_id', 'idempotency_key']);
        });
        $schema->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_f22_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_f22_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F22CrdtCollabService(new F22CrdtCollabRepository(), $this->resilience);
        $this->controller = new F22CrdtCollabController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f22-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/r11-crdt-multiplayer-co-editing-presence', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);

        return $req;
    }

    /**
     * @return array<string, mixed>
     */
    private function validPayload(): array
    {
        return [
            'contract_version' => 'contracts.collab.yjs.ws.v1',
            'document_id' => 'inv-doc-2026-001',
            'base_vector_clock' => [
                'peer-a' => 1,
                'peer-b' => 2,
            ],
            'deltas' => [
                ['peer_id' => 'peer-a', 'clock' => 3, 'field' => 'line_1_qty', 'value' => 10],
                ['peer_id' => 'peer-b', 'clock' => 3, 'field' => 'line_1_qty', 'value' => 12],
                ['peer_id' => 'peer-a', 'clock' => 4, 'field' => 'notes', 'value' => 'Net 30'],
                ['peer_id' => 'peer-c', 'clock' => 2, 'field' => 'notes', 'value' => 'Stale note'],
            ],
            'presence' => [
                ['peer_id' => 'peer-a', 'cursor_line' => 12, 'active' => true],
                ['peer_id' => 'peer-b', 'cursor_line' => 18, 'active' => true],
                ['peer_id' => 'peer-c', 'cursor_line' => 4, 'active' => false],
            ],
        ];
    }

    public function testCommutativeIdempotentCrdtMergeAndIdempotencyReplay(): void
    {
        $payloadOrderA = $this->validPayload();
        $payloadOrderB = $payloadOrderA;
        $payloadOrderB['deltas'] = array_reverse($payloadOrderA['deltas']);
        // Duplicate an existing delta to verify idempotency of CRDT state-vector merge
        $payloadOrderB['deltas'][] = ['peer_id' => 'peer-b', 'clock' => 3, 'field' => 'line_1_qty', 'value' => 12];

        $resA = $this->controller->execute($this->makeRequest('POST', $payloadOrderA, $this->alphaKey, 'idem-order-a'));
        self::assertSame(201, $resA->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resA->headers->get('Cache-Control'));

        $resB = $this->controller->execute($this->makeRequest('POST', $payloadOrderB, $this->alphaKey, 'idem-order-b'));
        self::assertSame(201, $resB->getStatusCode());

        $jsonA = json_decode((string) $resA->getContent(), true);
        $jsonB = json_decode((string) $resB->getContent(), true);

        // LWW tie-breaker: equal clock=3 => lexicographically higher peer-b beats peer-a
        self::assertSame(12, $jsonA['data']['result']['merged_state']['line_1_qty']);
        // Higher clock=4 from peer-a beats clock=2 from peer-c
        self::assertSame('Net 30', $jsonA['data']['result']['merged_state']['notes']);
        // Exact convergence across permutations and duplicate deltas
        self::assertSame($jsonA['data']['result']['merged_state'], $jsonB['data']['result']['merged_state']);
        self::assertSame($jsonA['data']['result']['merged_vector_clock'], $jsonB['data']['result']['merged_vector_clock']);
        self::assertSame($jsonA['data']['result']['state_digest'], $jsonB['data']['result']['state_digest']);
        self::assertSame(['peer-a' => 4, 'peer-b' => 3, 'peer-c' => 2], $jsonA['data']['result']['merged_vector_clock']);
        self::assertTrue($jsonA['data']['result']['sla']['meets_sla']);
        self::assertSame(40.0, (float) $jsonA['data']['result']['sla']['p95_target_ms']);
        self::assertSame('com.meridian.r20.r11_crdt_multiplayer_co_editing_presence.v1', $jsonA['event']['type']);
        self::assertSame('/api/v2/invoise_rj/r11-crdt-multiplayer-co-editing-presence', $jsonA['event']['source']);

        // HTTP Idempotency-Key replay returns 200 with replayed=true
        $replay = $this->controller->execute($this->makeRequest('POST', $payloadOrderA, $this->alphaKey, 'idem-order-a'));
        self::assertSame(200, $replay->getStatusCode());
        $replayJson = json_decode((string) $replay->getContent(), true);
        self::assertTrue($replayJson['replayed']);
        self::assertSame($jsonA['data']['id'], $replayJson['data']['id']);
    }

    public function testSupportsTwentyFivePlusConcurrentEditorsWithinPropagationSla(): void
    {
        $deltas = [];
        $presence = [];
        for ($i = 1; $i <= 30; $i++) {
            $peerId = sprintf('editor-%02d', $i);
            $deltas[] = [
                'peer_id' => $peerId,
                'clock' => $i,
                'field' => 'section_' . (($i % 10) + 1),
                'value' => 'revision-' . $i,
            ];
            $presence[] = [
                'peer_id' => $peerId,
                'cursor_line' => $i * 3,
                'active' => true,
            ];
        }

        $res = $this->controller->execute($this->makeRequest('POST', [
            'contract_version' => 'contracts.collab.yjs.ws.v1',
            'document_id' => 'inv-doc-multiplayer-30',
            'base_vector_clock' => [],
            'deltas' => $deltas,
            'presence' => $presence,
        ], $this->alphaKey, 'idem-30-editors'));

        self::assertSame(201, $res->getStatusCode());
        $json = json_decode((string) $res->getContent(), true);
        self::assertSame(30, $json['data']['result']['presence']['active_editors']);
        self::assertSame(30, $json['data']['result']['presence']['total_registered']);
        self::assertCount(30, $json['data']['result']['merged_vector_clock']);
        self::assertTrue($json['data']['result']['sla']['meets_sla']);
        self::assertLessThan(40.0, (float) $json['data']['result']['sla']['propagation_latency_ms']);
    }

    public function testFailClosedAuthSpoofedTenantHeaderAndCrossTenantIdor(): void
    {
        self::assertSame(401, $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-auth'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        // Cross-tenant IDOR attempt returns 404
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'compacted'], $this->betaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testOptimisticLockConflictAndListAndValidationRejections(): void
    {
        // Reject invalid contract version & empty deltas
        $badContract = $this->validPayload();
        $badContract['contract_version'] = 'invalid.contract.v0';
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $badContract, $this->alphaKey, 'idem-bad-c'))->getStatusCode());

        $emptyDeltas = $this->validPayload();
        $emptyDeltas['deltas'] = [];
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $emptyDeltas, $this->alphaKey, 'idem-empty'))->getStatusCode());

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-crud'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', [], $this->alphaKey));
        self::assertSame(200, $listRes->getStatusCode());
        $listJson = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listJson['count']);

        // Missing expected_version => 400
        self::assertSame(400, $this->controller->update($this->makeRequest('PUT', ['status' => 'compacted'], $this->alphaKey), $id)->getStatusCode());

        // Valid expected_version=1 => 200 and version increments to 2
        $updRes = $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'compacted'], $this->alphaKey), $id);
        self::assertSame(200, $updRes->getStatusCode());
        $updJson = json_decode((string) $updRes->getContent(), true);
        self::assertSame(2, $updJson['data']['version']);
        self::assertSame('compacted', $updJson['data']['status']);

        // Stale expected_version=1 => 409 VERSION_CONFLICT
        self::assertSame(409, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'converged'], $this->alphaKey), $id)->getStatusCode());
    }

    public function testDegradedFallbackLocalCrdtOutboxAndSoftDeleteNoResurrectionNoQuotaRefund(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-degraded'));
        self::assertSame(201, $res->getStatusCode());

        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('local_crdt_outbox', $json['data']['status']);
        self::assertSame('local_crdt_outbox', $json['data']['result']['fallback_mode']);

        $id = (string) $json['data']['id'];
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        // 4 deltas consumed -> immutable quota ledger retains 4 units with no refund on delete
        self::assertSame(4, $delJson['data']['immutable_quota_consumed']);

        // Soft-deleted record returns 404 on GET and cannot be resurrected via PUT
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'converged'], $this->alphaKey), $id)->getStatusCode());
    }
}
