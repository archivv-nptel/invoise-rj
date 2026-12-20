<?php

declare(strict_types=1);

namespace Tests\Production\Batch6;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Controllers\F29VoiceTtsController;
use App\Production\Batch6\Repositories\F29VoiceTtsRepository;
use App\Production\Batch6\Services\F29VoiceTtsService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;

final class F29VoiceTtsTest extends TestCase
{
    private Capsule $capsule;
    private F29VoiceTtsController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaKey = 'inv_test_f29_alpha_secret_0001';
    private string $betaKey = 'inv_test_f29_beta_secret_0002';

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
        $schema->create('invoise_rj_audio_media_sessions_f29', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('synthesized');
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
            'id' => 'key_alpha',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'actor_alpha',
            'key_name' => 'Alpha Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);
        InvoiseApiKey::query()->create([
            'id' => 'key_beta',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'actor_beta',
            'key_name' => 'Beta Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaKey),
            'roles_json' => ['billing:read', 'billing:write'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard();
        $service = new F29VoiceTtsService(new F29VoiceTtsRepository(), $this->resilience);
        $this->controller = new F29VoiceTtsController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $body
     */
    private function makeRequest(string $method, array $body, ?string $apiKey, string $idemKey = 'idem-f29-1'): Request
    {
        $req = Request::create('/api/v2/invoise_rj/voice-tts', $method, $body);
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
            'contract_version' => 'contracts.audio.tts.http.v1',
            'locale' => 'hi-IN',
            'codec' => 'opus',
            'text' => 'Invoice 1042 for Acme Corp is ready for review and payment settlement.',
            'vad_frame_energies' => [0.1, 0.2, 0.7, 0.9, 0.3, 0.1, 0.05, 0.8, 0.85, 0.2],
            'voice_command' => 'create_invoice',
        ];
    }

    public function testHappyPathMultilingualTtsVadSegmentationVoiceIntentAndSla(): void
    {
        $res = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey));
        self::assertSame(201, $res->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res->headers->get('Cache-Control'));

        /** @var array<string, mixed> $json */
        $json = json_decode((string) $res->getContent(), true);
        self::assertFalse($json['replayed']);
        self::assertSame('synthesized', $json['data']['status']);
        self::assertSame('com.meridian.r20.r02_multilingual_tts_r10_voice_command_mode.v1', $json['event']['type']);

        $result = $json['data']['result'];
        self::assertSame('OWN-09', $result['contract_id']);
        self::assertSame('hi-IN', $result['locale']);
        self::assertSame('opus', $result['codec']);
        self::assertTrue($result['sla_met']);
        self::assertLessThan(220.0, (float) $result['ttfa_ms']);
        self::assertFalse($result['degraded_fallback_used']);

        // Silero VAD: segment 1 frames 2..5 (40..120ms), segment 2 frames 7..9 (140..200ms)
        self::assertCount(2, $result['speech_segments']);
        self::assertSame(40, $result['speech_segments'][0]['start_ms']);
        self::assertSame(120, $result['speech_segments'][0]['end_ms']);
        self::assertSame(140, $result['speech_segments'][1]['start_ms']);
        self::assertSame(200, $result['speech_segments'][1]['end_ms']);

        // Streaming audio chunks
        self::assertNotEmpty($result['audio_chunks']);
        self::assertSame(1, $result['audio_chunks'][0]['seq']);
        self::assertSame(64, strlen((string) $result['audio_chunks'][0]['chunk_sha256']));

        // R10 voice intent parser
        self::assertSame('create_invoice', $result['voice_intent']['intent']);
        self::assertSame('billing.invoices.create', $result['voice_intent']['handler']);
        self::assertTrue($result['voice_intent']['safe']);
    }

    public function testIdempotentReplayReturns200WithoutDuplicateCreation(): void
    {
        $res1 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-replay-1'));
        self::assertSame(201, $res1->getStatusCode());
        $json1 = json_decode((string) $res1->getContent(), true);

        $res2 = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-replay-1'));
        self::assertSame(200, $res2->getStatusCode());
        self::assertStringContainsString('no-store', (string) $res2->headers->get('Cache-Control'));
        $json2 = json_decode((string) $res2->getContent(), true);

        self::assertTrue($json2['replayed']);
        self::assertSame($json1['data']['id'], $json2['data']['id']);

        $list = json_decode((string) $this->controller->index($this->makeRequest('GET', [], $this->alphaKey))->getContent(), true);
        self::assertSame(1, $list['count']);
    }

    public function testRejectsUnsupportedLocaleCodecInvalidVadAndUnsafeVoiceCommands(): void
    {
        $badLocale = $this->validPayload();
        $badLocale['locale'] = 'zz-ZZ';
        $resLocale = $this->controller->execute($this->makeRequest('POST', $badLocale, $this->alphaKey, 'idem-bad-loc'));
        self::assertSame(400, $resLocale->getStatusCode());
        self::assertStringContainsString('UNSUPPORTED_LOCALE', (string) $resLocale->getContent());

        $badCodec = $this->validPayload();
        $badCodec['codec'] = 'mp3_lossy';
        $resCodec = $this->controller->execute($this->makeRequest('POST', $badCodec, $this->alphaKey, 'idem-bad-codec'));
        self::assertSame(400, $resCodec->getStatusCode());
        self::assertStringContainsString('UNSUPPORTED_CODEC', (string) $resCodec->getContent());

        $badVad = $this->validPayload();
        $badVad['vad_frame_energies'] = [0.2, 1.4];
        $resVad = $this->controller->execute($this->makeRequest('POST', $badVad, $this->alphaKey, 'idem-bad-vad'));
        self::assertSame(400, $resVad->getStatusCode());
        self::assertStringContainsString('INVALID_VAD_FRAME_ENERGIES', (string) $resVad->getContent());

        $sqlInjection = $this->validPayload();
        $sqlInjection['voice_command'] = 'drop table invoices';
        $resDrop = $this->controller->execute($this->makeRequest('POST', $sqlInjection, $this->alphaKey, 'idem-bad-cmd1'));
        self::assertSame(400, $resDrop->getStatusCode());
        self::assertStringContainsString('UNSUPPORTED_VOICE_COMMAND', (string) $resDrop->getContent());

        $deleteAll = $this->validPayload();
        $deleteAll['voice_command'] = 'delete all';
        $resDelAll = $this->controller->execute($this->makeRequest('POST', $deleteAll, $this->alphaKey, 'idem-bad-cmd2'));
        self::assertSame(400, $resDelAll->getStatusCode());
        self::assertStringContainsString('UNSUPPORTED_VOICE_COMMAND', (string) $resDelAll->getContent());

        $badText = $this->validPayload();
        $badText['text'] = "Hello\x00World";
        $resCtrl = $this->controller->execute($this->makeRequest('POST', $badText, $this->alphaKey, 'idem-bad-txt'));
        self::assertSame(400, $resCtrl->getStatusCode());
        self::assertStringContainsString('INVALID_TEXT', (string) $resCtrl->getContent());
    }

    public function testFailClosedAuthSpoofedTenantHeaderAndCrossTenantIdor(): void
    {
        $unauth = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), null, 'idem-unauth'));
        self::assertSame(401, $unauth->getStatusCode());
        self::assertStringContainsString('no-store', (string) $unauth->headers->get('Cache-Control'));

        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-idor'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $spoof = $this->makeRequest('GET', [], $this->alphaKey);
        $spoof->headers->set('x-tenant-id', 'tenant_beta');
        self::assertSame(403, $this->controller->show($spoof, $id)->getStatusCode());

        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->betaKey), $id)->getStatusCode());
    }

    public function testOptimisticLockConflictReturns409(): void
    {
        $created = json_decode((string) $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-lock'))->getContent(), true);
        $id = (string) $created['data']['id'];

        $okUpdate = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'codec' => 'pcm_16k', 'voice_command' => 'check_overdue'], $this->alphaKey),
            $id,
        );
        self::assertSame(200, $okUpdate->getStatusCode());
        self::assertStringContainsString('no-store', (string) $okUpdate->headers->get('Cache-Control'));
        $updatedJson = json_decode((string) $okUpdate->getContent(), true);
        self::assertSame(2, $updatedJson['data']['version']);
        self::assertSame('pcm_16k', $updatedJson['data']['result']['codec']);
        self::assertSame('check_overdue', $updatedJson['data']['result']['voice_intent']['intent']);

        $conflict = $this->controller->update(
            $this->makeRequest('PUT', ['expected_version' => 1, 'locale' => 'en-US'], $this->alphaKey),
            $id,
        );
        self::assertSame(409, $conflict->getStatusCode());
        self::assertStringContainsString('VERSION_CONFLICT', (string) $conflict->getContent());
    }

    public function testDegradedFallbackEmitsTextOnlyTranscriptAndSoftDeletePreservesQuotaLedger(): void
    {
        $normalRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-normal-quota'));
        self::assertSame(201, $normalRes->getStatusCode());
        $normalJson = json_decode((string) $normalRes->getContent(), true);
        $expectedInitialQuota = count($normalJson['data']['result']['audio_chunks']);
        self::assertGreaterThan(0, $expectedInitialQuota);

        $this->resilience->setTenantDegraded('tenant_alpha', true);
        $degRes = $this->controller->execute($this->makeRequest('POST', $this->validPayload(), $this->alphaKey, 'idem-degraded'));
        self::assertSame(201, $degRes->getStatusCode());
        self::assertStringContainsString('no-store', (string) $degRes->headers->get('Cache-Control'));

        $degJson = json_decode((string) $degRes->getContent(), true);
        self::assertTrue($degJson['data']['degraded_fallback_used']);
        self::assertSame('degraded_text_only', $degJson['data']['status']);
        self::assertSame([], $degJson['data']['result']['audio_chunks']);
        self::assertSame($this->validPayload()['text'], $degJson['data']['result']['caption_transcript']);

        $degId = (string) $degJson['data']['id'];
        $delRes = $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $degId);
        self::assertSame(200, $delRes->getStatusCode());
        $delJson = json_decode((string) $delRes->getContent(), true);
        self::assertTrue($delJson['data']['deleted']);
        // Quota ledger is never refunded on soft delete (initial chunks + 1 unit for degraded session)
        self::assertSame($expectedInitialQuota + 1, $delJson['data']['immutable_quota_consumed']);

        // Prevent resurrection after soft delete
        self::assertSame(404, $this->controller->show($this->makeRequest('GET', [], $this->alphaKey), $degId)->getStatusCode());
        self::assertSame(404, $this->controller->update($this->makeRequest('PUT', ['expected_version' => 1], $this->alphaKey), $degId)->getStatusCode());
        self::assertSame(404, $this->controller->destroy($this->makeRequest('DELETE', [], $this->alphaKey), $degId)->getStatusCode());
    }
}
