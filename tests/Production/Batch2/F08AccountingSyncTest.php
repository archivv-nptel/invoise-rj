<?php

declare(strict_types=1);

namespace Tests\Production\Batch2;

use App\Models\InvoiseApiKey;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Controllers\F08AccountingSyncController;
use App\Production\Batch2\Repositories\F08AccountingSyncRepository;
use App\Production\Batch2\Services\F08AccountingSyncService;
use App\Security\InvoiseAuthGuard;
use App\Security\InvoiseCrypto;
use Illuminate\Database\Capsule\Manager as Capsule;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class F08AccountingSyncTest extends TestCase
{
    private const SIGNING_SECRET = 'batch2-f08-production-signing-secret-32b!';

    private Capsule $capsule;
    private F08AccountingSyncController $controller;
    private TenantResilienceGuard $resilience;
    private string $alphaWriteToken = 'inv_f08_alpha_write_secret_token_001';
    private string $alphaReadToken = 'inv_f08_alpha_read_secret_token_002';
    private string $betaWriteToken = 'inv_f08_beta_write_secret_token_003';

    protected function setUp(): void
    {
        parent::setUp();
        putenv('INVOISE_SIGNING_SECRET=' . self::SIGNING_SECRET);

        $this->capsule = new Capsule();
        $this->capsule->addConnection([
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        $this->capsule->setAsGlobal();
        $this->capsule->bootEloquent();

        $this->capsule->schema()->create('invoise_api_keys', function (Blueprint $table): void {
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

        $this->capsule->schema()->create('invoise_rj_core_f08_state_f08', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('actor_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 48)->default('completed');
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

        $this->capsule->schema()->create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64);
            $table->string('feature_id', 16);
            $table->string('record_id', 64);
            $table->unsignedInteger('units_consumed')->default(1);
            $table->string('audit_checksum', 64);
            $table->timestamp('recorded_at');
        });

        InvoiseApiKey::query()->create([
            'id' => 'key_f08_alpha_w',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_w',
            'key_name' => 'Alpha Accounting Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaWriteToken),
            'roles_json' => ['accounting:write', 'accounting:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f08_alpha_r',
            'tenant_id' => 'tenant_alpha',
            'actor_id' => 'usr_alpha_r',
            'key_name' => 'Alpha Accounting Read',
            'token_hash' => InvoiseCrypto::sha256Hex($this->alphaReadToken),
            'roles_json' => ['accounting:read'],
            'is_revoked' => false,
        ]);

        InvoiseApiKey::query()->create([
            'id' => 'key_f08_beta_w',
            'tenant_id' => 'tenant_beta',
            'actor_id' => 'usr_beta_w',
            'key_name' => 'Beta Accounting Write',
            'token_hash' => InvoiseCrypto::sha256Hex($this->betaWriteToken),
            'roles_json' => ['accounting:write', 'accounting:read'],
            'is_revoked' => false,
        ]);

        $this->resilience = new TenantResilienceGuard(circuitThreshold: 5, circuitWindowSeconds: 30, rateLimitPerMinute: 120);
        $repo = new F08AccountingSyncRepository();
        $service = new F08AccountingSyncService($repo, $this->resilience);
        $this->controller = new F08AccountingSyncController(new InvoiseAuthGuard(), $service);
    }

    /**
     * @param  array<string, mixed>  $overrides
     * @return array<string, mixed>
     */
    private function baseJournalPayload(array $overrides = []): array
    {
        return array_merge([
            'provider' => 'xero',
            'abi_version' => 'xero.v2',
            'capabilities' => ['journal:read', 'journal:write', 'ledger:reconcile'],
            'cpu_quota_ms' => 1500,
            'ram_quota_mb' => 128,
            'posting_date' => '2026-12-18',
            'narration' => 'Invoice #INV-2026-001 revenue recognition',
            'journal_entries' => [
                ['account_code' => '1200', 'debit_cents' => 125000, 'credit_cents' => 0, 'currency' => 'USD', 'description' => 'Accounts Receivable'],
                ['account_code' => '4000', 'debit_cents' => 0, 'credit_cents' => 125000, 'currency' => 'USD', 'description' => 'SaaS Subscription Revenue'],
            ],
        ], $overrides);
    }

    public function test_full_crud_lifecycle_xero_idempotency_optimistic_lock_and_immutable_quota(): void
    {
        $payload = $this->baseJournalPayload();

        $req = Request::create(F08AccountingSyncService::SOURCE, 'POST', $payload);
        $req->headers->set('Authorization', 'Bearer ' . $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f08-001');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('R20-F08', $body['feature_id']);
        self::assertFalse($body['replayed']);
        self::assertSame(125000, $body['data']['result']['total_debit_cents']);
        self::assertSame(125000, $body['data']['result']['total_credit_cents']);
        self::assertSame('xero.v2.ManualJournal', $body['data']['result']['provider_payload']['schema']);
        self::assertSame(F08AccountingSyncService::EVENT_TYPE, $body['event']['type']);
        self::assertSame(F08AccountingSyncService::SOURCE, $body['event']['source']);
        self::assertSame(2, $body['quota_units_consumed']);

        $recordId = (string) $body['data']['id'];

        // Idempotent replay returns 200 without duplicating quota
        $replay = $this->controller->execute($req);
        self::assertSame(200, $replay->getStatusCode());
        self::assertStringContainsString('no-store', (string) $replay->headers->get('Cache-Control'));
        $replayBody = json_decode((string) $replay->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($replayBody['replayed']);
        self::assertSame($recordId, $replayBody['data']['id']);
        self::assertSame(2, $replayBody['quota_units_consumed']);

        // List & Get
        $listReq = Request::create(F08AccountingSyncService::SOURCE, 'GET', ['limit' => '10']);
        $listReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $listResp = $this->controller->index($listReq);
        self::assertSame(200, $listResp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $listResp->headers->get('Cache-Control'));
        $listBody = json_decode((string) $listResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertCount(1, $listBody['data']);

        $showReq = Request::create(F08AccountingSyncService::SOURCE . '/' . $recordId, 'GET');
        $showReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $showResp = $this->controller->show($showReq, $recordId);
        self::assertSame(200, $showResp->getStatusCode());

        // Optimistic lock update succeeds with expected_version=1
        $updReq = Request::create(F08AccountingSyncService::SOURCE . '/' . $recordId, 'PUT', $this->baseJournalPayload([
            'expected_version' => 1,
            'journal_entries' => [
                ['account_code' => '1200', 'debit_cents' => 250000, 'credit_cents' => 0, 'currency' => 'USD'],
                ['account_code' => '4000', 'debit_cents' => 0, 'credit_cents' => 250000, 'currency' => 'USD'],
            ],
        ]));
        $updReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $updResp = $this->controller->update($updReq, $recordId);
        self::assertSame(200, $updResp->getStatusCode());
        $updBody = json_decode((string) $updResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(2, $updBody['data']['version']);
        self::assertSame(250000, $updBody['data']['result']['total_debit_cents']);

        // Stale expected_version=1 fails closed with 409 VERSION_CONFLICT
        $staleResp = $this->controller->update($updReq, $recordId);
        self::assertSame(409, $staleResp->getStatusCode());
        $staleBody = json_decode((string) $staleResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('VERSION_CONFLICT', $staleBody['error']['code']);

        // Soft-delete preserves immutable quota ledger (still 2) and prevents resurrection (404 on update)
        $delReq = Request::create(F08AccountingSyncService::SOURCE . '/' . $recordId, 'DELETE');
        $delReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $delResp = $this->controller->destroy($delReq, $recordId);
        self::assertSame(200, $delResp->getStatusCode());
        $delBody = json_decode((string) $delResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($delBody['deleted']);
        self::assertSame(2, $delBody['quota_units_consumed']);

        $resurrectReq = Request::create(F08AccountingSyncService::SOURCE . '/' . $recordId, 'PUT', $this->baseJournalPayload(['expected_version' => 2]));
        $resurrectReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        self::assertSame(404, $this->controller->update($resurrectReq, $recordId)->getStatusCode());
    }

    public function test_quickbooks_and_tally_abi_lenses_emit_provider_mapped_payloads(): void
    {
        // QuickBooks v3 JournalEntry
        $qbReq = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'provider' => 'quickbooks',
            'abi_version' => 'quickbooks.v3',
        ]));
        $qbReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $qbReq->headers->set('Idempotency-Key', 'idem-f08-qb-1');
        $qbResp = $this->controller->execute($qbReq);
        self::assertSame(201, $qbResp->getStatusCode());
        $qbBody = json_decode((string) $qbResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('quickbooks.v3.JournalEntry', $qbBody['data']['result']['provider_payload']['schema']);
        self::assertCount(2, $qbBody['data']['result']['provider_payload']['JournalEntry']['Line']);
        self::assertSame('Debit', $qbBody['data']['result']['provider_payload']['JournalEntry']['Line'][0]['JournalEntryLineDetail']['PostingType']);
        self::assertSame('Credit', $qbBody['data']['result']['provider_payload']['JournalEntry']['Line'][1]['JournalEntryLineDetail']['PostingType']);

        // Tally XML v1 Voucher
        $tallyReq = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'provider' => 'tally',
            'abi_version' => 'tally.xml.v1',
            'capabilities' => ['journal:read', 'journal:write', 'xml:serialize'],
            'narration' => 'Sales & Tax <FY26>',
            'journal_entries' => [
                ['account_code' => 'Sundry Debtors', 'debit_cents' => 59000, 'credit_cents' => 0, 'currency' => 'INR'],
                ['account_code' => 'Sales Account', 'debit_cents' => 0, 'credit_cents' => 50000, 'currency' => 'INR'],
                ['account_code' => 'Output GST', 'debit_cents' => 0, 'credit_cents' => 9000, 'currency' => 'INR'],
            ],
        ]));
        $tallyReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $tallyReq->headers->set('Idempotency-Key', 'idem-f08-tally-1');
        $tallyResp = $this->controller->execute($tallyReq);
        self::assertSame(201, $tallyResp->getStatusCode());
        $tallyBody = json_decode((string) $tallyResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('tally.xml.v1.Voucher', $tallyBody['data']['result']['provider_payload']['schema']);
        $xml = (string) $tallyBody['data']['result']['provider_payload']['xml'];
        self::assertStringContainsString('<VOUCHER VCHTYPE="Journal" ACTION="Create">', $xml);
        self::assertStringContainsString('Sales &amp; Tax &lt;FY26&gt;', $xml);
        self::assertStringContainsString('<LEDGERNAME>Output GST</LEDGERNAME>', $xml);
        self::assertSame(['init', 'transform', 'reconcile', 'flush'], array_column($tallyBody['data']['result']['lifecycle_trace'], 'hook'));
    }

    public function test_rejects_unsupported_provider_abi_version_and_undeclared_capabilities(): void
    {
        // Unsupported provider -> 400
        $badProvider = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'provider' => 'netsuite',
            'abi_version' => 'netsuite.v1',
        ]));
        $badProvider->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badProvider->headers->set('Idempotency-Key', 'idem-f08-bad-prov');
        $resp1 = $this->controller->execute($badProvider);
        self::assertSame(400, $resp1->getStatusCode());
        $body1 = json_decode((string) $resp1->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('UNSUPPORTED_PROVIDER', $body1['error']['code']);

        // Mismatched ABI version -> 400
        $badAbi = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'provider' => 'xero',
            'abi_version' => 'xero.v99',
        ]));
        $badAbi->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badAbi->headers->set('Idempotency-Key', 'idem-f08-bad-abi');
        $resp2 = $this->controller->execute($badAbi);
        self::assertSame(400, $resp2->getStatusCode());
        $body2 = json_decode((string) $resp2->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('UNSUPPORTED_ABI_VERSION', $body2['error']['code']);

        // Undeclared capability -> 400
        $badCap = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'capabilities' => ['journal:read', 'host:shell_exec'],
        ]));
        $badCap->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $badCap->headers->set('Idempotency-Key', 'idem-f08-bad-cap');
        $resp3 = $this->controller->execute($badCap);
        self::assertSame(400, $resp3->getStatusCode());
        $body3 = json_decode((string) $resp3->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('UNDECLARED_CAPABILITY', $body3['error']['code']);
    }

    public function test_enforces_hard_cpu_and_ram_isolate_quotas(): void
    {
        // CPU quota > 5000ms -> 422
        $overCpu = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'cpu_quota_ms' => 5001,
        ]));
        $overCpu->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $overCpu->headers->set('Idempotency-Key', 'idem-f08-cpu-over');
        $respCpu = $this->controller->execute($overCpu);
        self::assertSame(422, $respCpu->getStatusCode());
        $bodyCpu = json_decode((string) $respCpu->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('ISOLATE_QUOTA_EXCEEDED', $bodyCpu['error']['code']);

        // RAM quota > 256MB -> 422
        $overRam = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'ram_quota_mb' => 512,
        ]));
        $overRam->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $overRam->headers->set('Idempotency-Key', 'idem-f08-ram-over');
        $respRam = $this->controller->execute($overRam);
        self::assertSame(422, $respRam->getStatusCode());

        // Simulated budget exceeds declared quota -> 422
        $overSim = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'cpu_quota_ms' => 1000,
            'simulated_cpu_ms' => 1500,
        ]));
        $overSim->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $overSim->headers->set('Idempotency-Key', 'idem-f08-sim-over');
        $respSim = $this->controller->execute($overSim);
        self::assertSame(422, $respSim->getStatusCode());
    }

    public function test_isolates_plugin_faults_without_host_process_crash_propagation(): void
    {
        $req = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'simulate_plugin_fault' => true,
            'fault_hook' => 'reconcile',
        ]));
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f08-fault-1');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp->headers->get('Cache-Control'));

        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('isolated_fault', $body['data']['status']);
        self::assertTrue($body['data']['result']['isolate_fault_contained']);
        self::assertSame('reconcile', $body['data']['result']['fault_hook']);
        self::assertTrue($body['data']['result']['host_process_stable']);
        self::assertFalse($body['data']['result']['external_dispatched']);
    }

    public function test_rejects_unbalanced_double_entry_journal_and_currency_mismatch(): void
    {
        $unbalanced = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'journal_entries' => [
                ['account_code' => '1200', 'debit_cents' => 10000, 'credit_cents' => 0, 'currency' => 'USD'],
                ['account_code' => '4000', 'debit_cents' => 0, 'credit_cents' => 9999, 'currency' => 'USD'],
            ],
        ]));
        $unbalanced->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $unbalanced->headers->set('Idempotency-Key', 'idem-f08-unbal-1');

        $resp = $this->controller->execute($unbalanced);
        self::assertSame(400, $resp->getStatusCode());
        $body = json_decode((string) $resp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('UNBALANCED_JOURNAL', $body['error']['code']);
        self::assertSame(1, $body['error']['details']['imbalance_cents']);

        $mixedCurrency = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'journal_entries' => [
                ['account_code' => '1200', 'debit_cents' => 10000, 'credit_cents' => 0, 'currency' => 'USD'],
                ['account_code' => '4000', 'debit_cents' => 0, 'credit_cents' => 10000, 'currency' => 'EUR'],
            ],
        ]));
        $mixedCurrency->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $mixedCurrency->headers->set('Idempotency-Key', 'idem-f08-curr-1');

        $currResp = $this->controller->execute($mixedCurrency);
        self::assertSame(400, $currResp->getStatusCode());
        $currBody = json_decode((string) $currResp->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('CURRENCY_MISMATCH', $currBody['error']['code']);
    }

    public function test_vaults_credentials_with_aes256_gcm_tenant_aad_and_never_leaks_plaintext(): void
    {
        $rawSecret = 'xero_oauth_live_secret_do_not_leak_987654';
        $req = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload([
            'connector_secret' => $rawSecret,
        ]));
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f08-vault-1');

        $resp = $this->controller->execute($req);
        self::assertSame(201, $resp->getStatusCode());
        $rawResponseText = (string) $resp->getContent();
        self::assertStringNotContainsString($rawSecret, $rawResponseText);

        $body = json_decode($rawResponseText, true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $body['data']['id'];
        self::assertTrue($body['data']['result']['credential_vaulted']);
        self::assertSame('aes-256-gcm', $body['data']['payload']['credential_vault']['cipher']);
        self::assertTrue($body['data']['payload']['credential_vault']['aad_tenant_bound']);

        // Verify raw SQLite row does not contain plaintext credential
        $dbRow = $this->capsule->getConnection()->table('invoise_rj_core_f08_state_f08')->where('id', $recordId)->first();
        self::assertNotNull($dbRow);
        $dbRowArray = (array) $dbRow;
        self::assertStringNotContainsString($rawSecret, (string) ($dbRowArray['payload_json'] ?? ''));
        self::assertStringNotContainsString($rawSecret, (string) ($dbRowArray['result_json'] ?? ''));

        // Verify AES-256-GCM envelope decrypts ONLY with tenant_alpha AAD
        $envelope = (string) $body['data']['payload']['credential_vault']['ciphertext_envelope'];
        self::assertSame($rawSecret, InvoiseCrypto::decryptAes256Gcm($envelope, self::SIGNING_SECRET, 'tenant_alpha'));

        $this->expectException(RuntimeException::class);
        InvoiseCrypto::decryptAes256Gcm($envelope, self::SIGNING_SECRET, 'tenant_beta');
    }

    public function test_ses2_per_tenant_degraded_outbox_fallback_and_rate_limit_429(): void
    {
        $this->resilience->setTenantDegraded('tenant_alpha', true);

        $reqA = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $reqA->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $reqA->headers->set('Idempotency-Key', 'idem-f08-deg-a');
        $respA = $this->controller->execute($reqA);
        self::assertSame(201, $respA->getStatusCode());
        $bodyA = json_decode((string) $respA->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertTrue($bodyA['data']['degraded_fallback_used']);
        self::assertSame('completed_degraded', $bodyA['data']['status']);
        self::assertSame('local_outbox_staging', $bodyA['data']['result']['dispatch_mode']);
        self::assertFalse($bodyA['data']['result']['external_dispatched']);
        self::assertTrue($bodyA['data']['result']['outbox_queued']);
        self::assertNotEmpty($bodyA['data']['result']['outbox_entry_id']);

        // tenant_beta remains unaffected (strict per-tenant isolation)
        $reqB = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $reqB->headers->set('X-API-TOKEN', $this->betaWriteToken);
        $reqB->headers->set('Idempotency-Key', 'idem-f08-deg-b');
        $bodyB = json_decode((string) $this->controller->execute($reqB)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        self::assertFalse($bodyB['data']['degraded_fallback_used']);
        self::assertTrue($bodyB['data']['result']['external_dispatched']);

        // 429 rate limit with tight bucket
        $tightGuard = new TenantResilienceGuard(5, 30, 1);
        $tightCtrl = new F08AccountingSyncController(
            new InvoiseAuthGuard(),
            new F08AccountingSyncService(new F08AccountingSyncRepository(), $tightGuard),
        );
        $r1 = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $r1->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r1->headers->set('Idempotency-Key', 'idem-f08-rl-1');
        self::assertSame(201, $tightCtrl->execute($r1)->getStatusCode());

        $r2 = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $r2->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $r2->headers->set('Idempotency-Key', 'idem-f08-rl-2');
        self::assertSame(429, $tightCtrl->execute($r2)->getStatusCode());
    }

    public function test_sse_progress_stream_headers_and_deterministic_lifecycle_frames(): void
    {
        $req = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $req->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $req->headers->set('Idempotency-Key', 'idem-f08-sse-1');
        $created = json_decode((string) $this->controller->execute($req)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $created['data']['id'];

        $sseReq = Request::create(F08AccountingSyncService::SOURCE . '/' . $recordId . '/stream', 'GET');
        $sseReq->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $sseResp = $this->controller->stream($sseReq, $recordId);

        self::assertSame(200, $sseResp->getStatusCode());
        self::assertSame('text/event-stream', $sseResp->headers->get('Content-Type'));
        self::assertStringContainsString('no-store', (string) $sseResp->headers->get('Cache-Control'));

        ob_start();
        $sseResp->sendContent();
        $streamOutput = (string) ob_get_clean();

        self::assertStringContainsString('event: accounting_sync.progress', $streamOutput);
        self::assertStringContainsString('"hook":"init"', $streamOutput);
        self::assertStringContainsString('"hook":"transform"', $streamOutput);
        self::assertStringContainsString('"hook":"reconcile"', $streamOutput);
        self::assertStringContainsString('"hook":"flush"', $streamOutput);
    }

    public function test_fail_closed_auth_spoofed_headers_forbidden_role_and_cross_tenant_isolation(): void
    {
        // 401 on spoofed headers without real credential
        $spoofed = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $spoofed->headers->set('X-Tenant-Id', 'tenant_alpha');
        $spoofed->headers->set('X-Actor-Roles', 'admin');
        $resp401 = $this->controller->execute($spoofed);
        self::assertSame(401, $resp401->getStatusCode());
        self::assertStringContainsString('no-store', (string) $resp401->headers->get('Cache-Control'));

        // 403 on read-only role attempting write
        $forbidden = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $forbidden->headers->set('X-API-TOKEN', $this->alphaReadToken);
        self::assertSame(403, $this->controller->execute($forbidden)->getStatusCode());

        // 403 on cross-tenant header mismatch
        $crossHeader = Request::create(F08AccountingSyncService::SOURCE, 'GET');
        $crossHeader->headers->set('X-API-TOKEN', $this->alphaReadToken);
        $crossHeader->headers->set('X-Tenant-Id', 'tenant_beta');
        self::assertSame(403, $this->controller->index($crossHeader)->getStatusCode());

        // 404 when tenant_beta tries to read tenant_alpha's record
        $createReq = Request::create(F08AccountingSyncService::SOURCE, 'POST', $this->baseJournalPayload());
        $createReq->headers->set('X-API-TOKEN', $this->alphaWriteToken);
        $createReq->headers->set('Idempotency-Key', 'idem-f08-iso-1');
        $created = json_decode((string) $this->controller->execute($createReq)->getContent(), true, 512, JSON_THROW_ON_ERROR);
        $recordId = (string) $created['data']['id'];

        $betaShow = Request::create(F08AccountingSyncService::SOURCE . '/' . $recordId, 'GET');
        $betaShow->headers->set('X-API-TOKEN', $this->betaWriteToken);
        self::assertSame(404, $this->controller->show($betaShow, $recordId)->getStatusCode());
    }
}
