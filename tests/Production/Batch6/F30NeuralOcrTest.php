<?php

declare(strict_types=1);

namespace Tests\Production\Batch6;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Controllers\F30NeuralOcrController;
use App\Production\Batch6\Repositories\F30NeuralOcrRepository;
use App\Production\Batch6\Services\F30NeuralOcrService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F30NeuralOcrTest extends TestCase
{
    private Capsule $capsule;
    private F30NeuralOcrController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f30_alpha_secret_0001';
    private string $alphaReadKey = 'inv_test_f30_alpha_read_0002';
    private string $betaKey = 'inv_test_f30_beta_secret_0003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=batch6-test-signing-secret-0123456789abcdef');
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
        $schema->create('invoise_rj_ocr_extraction_jobs_f30', function (Blueprint $table): void {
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
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_f30',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_alpha_read_f30',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha_reader',
            'key_name' => 'Alpha Read Only',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadKey),
            'roles_json' => ['billing:read'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta_f30',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F30NeuralOcrService(new F30NeuralOcrRepository(), $this->resilience);
        $this->controller = new F30NeuralOcrController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f30-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/neural-ocr', $method, $body);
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
            'contract_version' => 'contracts.pdf.ops.http.v1',
            'filename' => 'invoice-2026-12.pdf',
            'mime_type' => 'application/pdf',
            'size_bytes' => 524288,
            'pages' => [
                [
                    'page_number' => 1,
                    'width_px' => 1000,
                    'height_px' => 2000,
                    'base_confidence' => 0.94,
                    'words' => [
                        ['text' => 'INVOICE', 'x1' => 100, 'y1' => 200, 'x2' => 400, 'y2' => 300],
                    ],
                    'table_rows' => [
                        ['Item', 'Amount'],
                        ['Widget', '$50.00'],
                    ],
                ],
                [
                    'page_number' => 2,
                    'width_px' => 1000,
                    'height_px' => 1000,
                    'base_confidence' => 0.80,
                    'words' => [
                        ['text' => 'SuryaPage', 'x1' => 250, 'y1' => 500, 'x2' => 750, 'y2' => 1200],
                    ],
                ],
                [
                    'page_number' => 3,
                    'width_px' => 800,
                    'height_px' => 1000,
                    'base_confidence' => 0.65,
                    'words' => [
                        ['text' => 'PaddlePage', 'x1' => 80, 'y1' => 100, 'x2' => 400, 'y2' => 200],
                    ],
                ],
                [
                    'page_number' => 4,
                    'width_px' => 1200,
                    'height_px' => 1600,
                    'base_confidence' => 0.42,
                    'words' => [
                        ['text' => 'VlmPage', 'x1' => 0, 'y1' => 0, 'x2' => 600, 'y2' => 800],
                    ],
                ],
            ],
        ];
    }

    public function testConfidenceRoutedOcrNormalizedBoxesMarkdownTableAndSla(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $json = json_decode((string) $res->getContent(), true);
        self::assertFalse($json['replayed']);
        self::assertSame('completed', $json['data']['status']);
        self::assertSame('com.meridian.r20.r34_neural_ocr_r43_attachment_ingestion.v1', $json['event']['type']);

        $result = $json['data']['result'];
        self::assertSame(4, $result['page_count']);
        self::assertSame(64, strlen((string) $result['document_sha256']));
        self::assertSame(['tesseract', 'surya', 'paddle', 'minicpm-v'], $result['engines_used']);
        self::assertSame('tesseract', $result['pages'][0]['engine']);
        self::assertSame('surya', $result['pages'][1]['engine']);
        self::assertSame('paddle', $result['pages'][2]['engine']);
        self::assertSame('minicpm-v', $result['pages'][3]['engine']);

        self::assertSame(
            ['x1' => 0.1, 'y1' => 0.1, 'x2' => 0.4, 'y2' => 0.15],
            $result['pages'][0]['words'][0]['bbox'],
        );
        // Out-of-bounds y2=1200 clamped to 1.0
        self::assertSame(1.0, (float) $result['pages'][1]['words'][0]['bbox']['y2']);

        $expectedTable = "| Item | Amount |\n| --- | --- |\n| Widget | \$50.00 |";
        self::assertSame($expectedTable, $result['pages'][0]['markdown_table']);
        self::assertTrue($result['sla']['sla_met']);
        self::assertLessThan(180.0, (float) $result['sla']['ms_per_page']);
    }

    public function testUnsafeFilenameMimeAndOversizedPayloadRejected(): void
    {
        $traversal = $this->validPayload();
        $traversal['filename'] = '../../etc/passwd.pdf';
        $resTraversal = $this->controller->execute($this->makeRequest('POST', $traversal, $this->alphaKey, 'idem-trav'));
        self::assertSame(400, $resTraversal->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resTraversal->headers->get('Cache-Control'));

        $nullByte = $this->validPayload();
        $nullByte['filename'] = "invoice\0.pdf";
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $nullByte, $this->alphaKey, 'idem-null'))->getStatusCode());

        foreach (['evil.exe', 'script.sh', 'shell.php', 'xss.js', 'vec.svg'] as $badName) {
            $bad = $this->validPayload();
            $bad['filename'] = $badName;
            self::assertSame(
                400,
                $this->controller->execute($this->makeRequest('POST', $bad, $this->alphaKey, 'idem-' . $badName))->getStatusCode(),
            );
        }

        $badMime = $this->validPayload();
        $badMime['mime_type'] = 'application/x-msdownload';
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $badMime, $this->alphaKey, 'idem-mime'))->getStatusCode());

        $oversized = $this->validPayload();
        $oversized['size_bytes'] = 26_214_401;
        self::assertSame(400, $this->controller->execute($this->makeRequest('POST', $oversized, $this->alphaKey, 'idem-big'))->getStatusCode());
    }

    public function testIdempotentReplayReturns200WithSameRecord(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-replay'));
        self::assertSame(201, $res1->getStatusCode());
        $json1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-replay'));
        self::assertSame(200, $res2->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        $json2 = json_decode((string) $res2->getContent(), true);

        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);
        self::assertSame($json1['data']['result']['document_sha256'], $json2['data']['result']['document_sha256']);
    }

    public function testOptimisticLockingConflictAndListGetUpdate(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-lock'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $listRes = $this->controller->index($this->makeRequest('GET', [], $this->alphaReadKey));
        self::assertSame(200, $listRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listRes->headers->get('Cache-Control'));
        $listJson = json_decode((string) $listRes->getContent(), true);
        self::assertSame(1, $listJson['count']);

        $updOk = $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'reviewed'], $this->alphaKey), $id);
        self::assertSame(200, $updOk->getStatusCode());
        $updJson = json_decode((string) $updOk->getContent(), true);
        self::assertSame(2, $updJson['data']['version']);
        self::assertSame('reviewed', $updJson['data']['status']);

        $updConflict = $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1, 'status' => 'archived'], $this->alphaKey), $id);
        self::assertSame(409, $updConflict->getStatusCode());
        self::assertStringContainsString('no-store', (string) $updConflict->headers->get('Cache-Control'));
        $conflictJson = json_decode((string) $updConflict->getContent(), true);
        self::assertSame('VERSION_CONFLICT', $conflictJson['error']['code']);
    }

    public function testCrossTenantIdorIsolationAndAuthGuards(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $forbidden = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaReadKey));
        self::assertSame(403, $forbidden->getStatusCode());
        self::assertStringContainsString('no-store', (string) $forbidden->headers->get('Cache-Control'));

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testDegradedFallbackForcesTesseractAndSoftDeletePreservesQuota(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-deg-f30'));
        self::assertSame(201, $res->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        $json = json_decode((string) $res->getContent(), true);
        self::assertTrue($json['data']['degraded_fallback_used']);
        self::assertSame('degraded_fast_path', $json['data']['status']);
        self::assertSame(['tesseract'], $json['data']['result']['engines_used']);
        self::assertSame(4, $json['data']['result']['engine_counts']['tesseract']);
        self::assertSame(0, $json['data']['result']['engine_counts']['minicpm-v']);

        $id = (string) $json['data']['id'];
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        self::assertSame(4, $delJson['data']['immutable_quota_consumed']);

        // Prevents resurrection
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1], $this->alphaKey), $id)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $id)->getStatusCode());
    }
}
