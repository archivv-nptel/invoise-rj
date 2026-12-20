<?php

declare(strict_types=1);

namespace Tests\Production\Batch4;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch4\Controllers\F17StoragePartitionController;
use App\Production\Batch4\Repositories\F17StoragePartitionRepository;
use App\Production\Batch4\Services\F17StoragePartitionService;
use App\Security\InvoiseAuthGuard;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F17StoragePartitionTest extends TestCase
{
    private Capsule $capsule;
    private F17StoragePartitionController $controller;
    private F17StoragePartitionRepository $repository;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f17_alpha_secret_0001';
    private string $betaKey = 'inv_test_f17_beta_secret_0002';
    private string $readOnlyKey = 'inv_test_f17_readonly_secret_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch4-test-signing-secret-0123456789abcdef');
        putenv('INVOISE_ENCRYPTION_KEY=base64:' . base64_encode(str_repeat('k', 32)));

        $this->capsule = new Capsule();
        $this->capsule->addConnection(['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $schema = $this->capsule->schema();
        $schema->create('invoise_api_keys', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('key_name', 128);
            $table->string('token_hash', 64)->unique();
            $table->json('roles_json');
            $table->boolean('is_revoked')->default(false);
            $table->timestamp('expires_at')->nullable();
            $table->timestamp('last_used_at')->nullable();
            $table->timestamps();
        });
        $schema->create('invoise_rj_storage_partition_catalog_f17', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48);
            $table->unsignedInteger('version')->default(1);
            $table->longText('payload_json');
            $table->longText('result_json');
            $table->string('audit_checksum', 128);
            $table->string('event_type', 160);
            $table->boolean('degraded_fallback_used')->default(false);
            $table->unsignedInteger('latency_ms')->default(0);
            $table->timestamp('created_at')->useCurrent();
            $table->timestamp('updated_at')->useCurrent();
            $table->timestamp('deleted_at')->nullable();
            $table->unique(['tenant_id', 'idempotency_key']);
        });
        $schema->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 32);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed');
            $table->string('audit_checksum', 128);
            $table->timestamp('recorded_at')->useCurrent();
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'alpha-storage-rw',
            'token_hash' => hash('sha256', $this->alphaKey),
            'roles_json' => ['storage:read', 'storage:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'beta-storage-rw',
            'token_hash' => hash('sha256', $this->betaKey),
            'roles_json' => ['storage:read', 'storage:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_readonly',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_readonly',
            'key_name' => 'alpha-storage-ro',
            'token_hash' => hash('sha256', $this->readOnlyKey),
            'roles_json' => ['storage:read'],
            'is_revoked' => false,
        ]);

        $this->repository = new F17StoragePartitionRepository();
        $this->resilience = new TenantResilienceGuard();
        $service = new F17StoragePartitionService($this->repository, $this->resilience);
        $this->controller = new F17StoragePartitionController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(
        string $method,
        array $body,
        ?string $apiKey,
        string $idemKey = 'idem-f17-1',
        ?string $tenantHeader = null,
    ): Request {
        $req = Request::create('/api/v2/invoise_rj/postgres-object-store-partitioning-backup', $method, $body);
        if ($apiKey !== null) {
            $req->headers->set('Authorization', 'Bearer ' . $apiKey);
        }
        $req->headers->set('Idempotency-Key', $idemKey);
        if ($tenantHeader !== null) {
            $req->headers->set('X-Tenant-Id', $tenantHeader);
        }

        return $req;
    }

    /**
     * @return array<string, mixed>
     */
    private function validPayload(): array
    {
        return [
            'contract_version' => 'internal.core.v1',
            'table_name' => 'invoices_ledger',
            'partition_month' => '2026-12',
            'shard_count' => 32,
            'estimated_rows' => 50_000_000,
            'backup_tier' => 'glacier_instant',
            'retention_days' => 365,
        ];
    }

    public function testExecuteComputesDeterministicSha256ShardManifestAndReplaysIdempotently(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res1->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res1->headers->get('Cache-Control'));

        /** @var array<string, mixed> $json1 */
        $json1 = json_decode((string) $res1->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $expectedShard = ((int) hexdec(substr(hash('sha256', 'tenant_alpha:invoices_ledger'), 0, 8))) % 32;
        $expectedKey = sprintf('invoices_ledger_p202612_s%03d', $expectedShard);

        self::assertFalse($json1['replayed']);
        self::assertSame('tenant_alpha', $json1['data']['tenant_id']);
        self::assertSame('active', $json1['data']['status']);
        self::assertSame($expectedShard, $json1['data']['result']['partition']['shard_index']);
        self::assertSame('sha256_hex_slice', $json1['data']['result']['partition']['hash_algorithm']);
        self::assertSame($expectedKey, $json1['data']['result']['partition']['partition_key']);
        self::assertSame('2026-12-01T00:00:00Z', $json1['data']['result']['partition']['range_start_utc']);
        self::assertSame('2027-01-01T00:00:00Z', $json1['data']['result']['partition']['range_end_utc']);
        self::assertSame(
            's3://invoise-rj-backups/glacier_instant/tenant_alpha/invoices_ledger/' . $expectedKey . '/manifest.json',
            $json1['data']['result']['backup_manifest']['uri'],
        );
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $json1['data']['result']['backup_manifest']['checksum_sha256']);
        self::assertSame(90, $json1['data']['result']['sla']['indexed_read_p95_budget_ms']);
        self::assertSame(50_000_000, $json1['data']['result']['sla']['reference_row_scale']);
        self::assertTrue($json1['data']['result']['sla']['within_sla']);
        self::assertSame('com.meridian.r20.postgres_object_store_partitioning_backup.v1', $json1['event']['type']);
        self::assertSame('/api/v2/invoise_rj/postgres-object-store-partitioning-backup', $json1['event']['source']);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(200, $res2->getStatusCode());
        /** @var array<string, mixed> $json2 */
        $json2 = json_decode((string) $res2->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
    }

    public function testFailClosedAuthTenantSpoofingRbacAndCrossTenantIdor(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $spoofed = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-spoof', 'tenant_beta'));
        self::assertSame(403, $spoofed->getStatusCode());

        $forbiddenRole = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->readOnlyKey, 'idem-ro'));
        self::assertSame(403, $forbiddenRole->getStatusCode());

        /** @var array<string, mixed> $created */
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $id = (string) $created['data']['id'];

        $idorShow = $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id);
        self::assertSame(404, $idorShow->getStatusCode());

        $betaList = $this->controller->index($this->makeRequest('GET', [], $this->betaKey));
        self::assertSame(200, $betaList->getStatusCode());
        /** @var array<string, mixed> $betaListJson */
        $betaListJson = json_decode((string) $betaList->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(0, $betaListJson['count']);

        $alphaList = $this->controller->index($this->makeRequest('GET', [], $this->readOnlyKey));
        self::assertSame(200, $alphaList->getStatusCode());
        /** @var array<string, mixed> $alphaListJson */
        $alphaListJson = json_decode((string) $alphaList->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(1, $alphaListJson['count']);
    }

    public function testRejectsInvalidPartitionAndBackupParameters(): void
    {
        $badContract = $this->validPayload();
        $badContract['contract_version'] = 'external.v2';
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $badContract, $this->alphaKey, 'idem-bad-1'))->getStatusCode());

        $badTable = $this->validPayload();
        $badTable['table_name'] = 'invoices; DROP TABLE users;--';
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $badTable, $this->alphaKey, 'idem-bad-2'))->getStatusCode());

        $badMonth = $this->validPayload();
        $badMonth['partition_month'] = '2026-13';
        self::assertSame(422, $this->controller->execute($this->makeRequest('POST', $badMonth, $this->alphaKey, 'idem-bad-3'))->getStatusCode());

        $badShards = $this->validPayload();
        $badShards['shard_count'] = 257;
        self::assertSame(422, $this->controller->execute($this->makeRequest('POST', $badShards, $this->alphaKey, 'idem-bad-4'))->getStatusCode());

        $badTier = $this->validPayload();
        $badTier['backup_tier'] = 'tape_archive';
        self::assertSame(422, $this->controller->execute($this->makeRequest('POST', $badTier, $this->alphaKey, 'idem-bad-5'))->getStatusCode());

        $badRetention = $this->validPayload();
        $badRetention['retention_days'] = 4000;
        self::assertSame(422, $this->controller->execute($this->makeRequest('POST', $badRetention, $this->alphaKey, 'idem-bad-6'))->getStatusCode());
    }

    public function testUpdateEnforcesOptimisticLockingAndRecomputesManifest(): void
    {
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey))->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $id = (string) $created['data']['id'];
        $originalChecksum = (string) $created['data']['result']['backup_manifest']['checksum_sha256'];

        $missingVer = $this->controller->update($this->makeRequest('PUT', ['backup_tier' => 'glacier_deep'], $this->alphaKey), $id);
        self::assertSame(400, $missingVer->getStatusCode());

        $updOk = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 1,
            'backup_tier' => 'glacier_deep',
            'retention_days' => 1825,
            'status' => 'archiving',
        ], $this->alphaKey), $id);
        self::assertSame(200, $updOk->getStatusCode());

        /** @var array<string, mixed> $updJson */
        $updJson = json_decode((string) $updOk->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $updJson['data']['version']);
        self::assertSame('archiving', $updJson['data']['status']);
        self::assertSame('glacier_deep', $updJson['data']['result']['backup_manifest']['backup_tier']);
        self::assertSame(1825, $updJson['data']['result']['backup_manifest']['retention_days']);
        self::assertNotSame($originalChecksum, $updJson['data']['result']['backup_manifest']['checksum_sha256']);

        $updConflict = $this->controller->update($this->makeRequest('PUT', [
            'expected_version' => 1,
            'backup_tier' => 'hot',
        ], $this->alphaKey), $id);
        self::assertSame(409, $updConflict->getStatusCode());
    }

    public function testDegradedFallbackIsTenantIsolatedAndUsesLocalCatalogSnapshot(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $alphaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg-alpha'));
        self::assertSame(201, $alphaRes->getStatusCode());
        /** @var array<string, mixed> $alphaJson */
        $alphaJson = json_decode((string) $alphaRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($alphaJson['data']['degraded_fallback_used']);
        self::assertSame('degraded_snapshot', $alphaJson['data']['status']);
        self::assertSame('local_catalog_snapshot', $alphaJson['data']['result']['fallback_mode']);

        $betaRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->betaKey, 'idem-deg-beta'));
        self::assertSame(201, $betaRes->getStatusCode());
        /** @var array<string, mixed> $betaJson */
        $betaJson = json_decode((string) $betaRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($betaJson['data']['degraded_fallback_used']);
        self::assertSame('active', $betaJson['data']['status']);
        self::assertSame('live_pg_object_store', $betaJson['data']['result']['fallback_mode']);
    }

    public function testSoftDeletePreservesImmutableQuotaAndPreventsResurrection(): void
    {
        /** @var array<string, mixed> $created */
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-del-1'))->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $id = (string) $created['data']['id'];

        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        /** @var array<string, mixed> $delJson */
        $delJson = json_decode((string) $delRes->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame($id, $delJson['data']['id']);
        self::assertSame(1, $delJson['data']['immutable_quota_consumed']);

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'active'], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id)->getStatusCode());
    }
}
