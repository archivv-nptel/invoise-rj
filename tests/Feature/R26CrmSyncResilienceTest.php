<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\R26\R26CrmDealToInvoiceAutoSyncAdapter;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class R26CrmSyncResilienceTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync';
    private const SCHEMA_VERSION = 'internal.core.v1';

    private string $tempDir = '';
    private string $certPath = '';
    private string $keyPath = '';
    private string $caPath = '';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        config()->set('r26_crm_sync.mode', 'standalone_l1');

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_16_000003_create_invoise_rj_core_f04_state_f04_table.php');
        if (is_object($migration) && method_exists($migration, 'up')) {
            $migration->up();
        }

        $this->tempDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r26_resilience_' . bin2hex(random_bytes(8));
        mkdir($this->tempDir, 0700, true);

        $this->certPath = $this->tempDir . DIRECTORY_SEPARATOR . 'client.crt';
        $this->keyPath = $this->tempDir . DIRECTORY_SEPARATOR . 'client.key';
        $this->caPath = $this->tempDir . DIRECTORY_SEPARATOR . 'ca.crt';

        file_put_contents($this->certPath, "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n");
        file_put_contents($this->keyPath, "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n");
        file_put_contents($this->caPath, "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8B\n-----END CERTIFICATE-----\n");
    }

    protected function tearDown(): void
    {
        foreach ([$this->certPath, $this->keyPath, $this->caPath] as $file) {
            if ($file !== '' && is_file($file)) {
                unlink($file);
            }
        }

        if ($this->tempDir !== '' && is_dir($this->tempDir)) {
            rmdir($this->tempDir);
        }

        parent::tearDown();
    }

    public function testConcurrentDuplicateIdempotencyKeyRaceReplays200AndRejectsMutated409(): void
    {
        $payload = $this->samplePayload('DL-RACE-IDEM-01');
        $headers = $this->headers('tenant-resilience', 'crm_sync_operator', 'idem-race-key-01');

        $first = $this->postJson(self::BASE_URI, $payload, $headers);
        $first->assertStatus(201);
        $executionId = (string) $first->json('execution_id');
        $checksum = (string) $first->json('audit_checksum');

        // Simulate rapid duplicate retries under identical Idempotency-Key
        for ($i = 0; $i < 4; $i++) {
            $replay = $this->postJson(self::BASE_URI, $payload, $headers);
            $replay->assertStatus(200);
            $replay->assertJsonPath('execution_id', $executionId);
            $replay->assertJsonPath('audit_checksum', $checksum);
            $replay->assertJsonPath('replayed', true);
        }

        // Mutated payload under the same Idempotency-Key must fail with 409 Conflict
        $mutated = $payload;
        $mutated['line_items'][0]['unit_price'] = '999.99';

        $conflict = $this->postJson(self::BASE_URI, $mutated, $headers);
        $conflict->assertStatus(409);
    }

    public function testOptimisticLockRaceReturns409OnStaleExpectedVersion(): void
    {
        $create = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-RACE-LOCK-01'),
            $this->headers('tenant-resilience', 'crm_sync_operator', 'idem-lock-create-01')
        );
        $create->assertStatus(201);
        $executionId = (string) $create->json('execution_id');
        $this->assertSame(1, (int) $create->json('version'));

        // Winner updates version 1 -> 2
        $winner = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'APPROVED',
                'expected_version' => 1,
                'reason' => 'Primary worker approved sync',
            ],
            $this->headers('tenant-resilience', 'crm_sync_operator', 'idem-lock-win-01')
        );
        $winner->assertStatus(200);
        $winner->assertJsonPath('version', 2);
        $winner->assertJsonPath('status', 'APPROVED');

        // Competing worker with stale expected_version=1 gets 409 Conflict
        $loser = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'CANCELLED',
                'expected_version' => 1,
                'reason' => 'Stale worker attempting conflicting transition',
            ],
            $this->headers('tenant-resilience', 'crm_sync_operator', 'idem-lock-lose-01')
        );
        $loser->assertStatus(409);

        // Verify persisted state remains APPROVED at version 2
        $show = $this->getJson(
            self::BASE_URI . '/' . $executionId,
            $this->headers('tenant-resilience', 'viewer')
        );
        $show->assertStatus(200);
        $show->assertJsonPath('status', 'APPROVED');
        $show->assertJsonPath('version', 2);
    }

    public function testDegradedSidecarFallbackUnder500MsWithDeterministicHeuristicExtraction(): void
    {
        $unavailableAdapter = new R26CrmDealToInvoiceAutoSyncAdapter(
            mode: 'mtls_sidecar',
            endpoint: 'https://sidecar.r26.internal/v1/extract',
            allowedHosts: ['sidecar.r26.internal'],
            mtls: [
                'cert_path' => $this->certPath,
                'key_path' => $this->keyPath,
                'ca_path' => $this->caPath,
            ],
            transport: static function (string $url, string $binaryPayload, array $options): array {
                return [
                    'status' => 503,
                    'body' => 'sidecar unavailable',
                    'headers' => [],
                ];
            },
            dnsResolver: static function (string $host): array {
                return ['198.51.100.42'];
            }
        );

        $this->app->instance(R26CrmDealToInvoiceAutoSyncAdapter::class, $unavailableAdapter);

        $payload = $this->samplePayload('DL-DEGRADED-500MS');

        $startNs = hrtime(true);
        $response = $this->postJson(
            self::BASE_URI,
            $payload,
            $this->headers('tenant-resilience', 'crm_sync_operator', 'idem-degraded-01')
        );
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        $response->assertStatus(201);
        $response->assertJsonPath('schema_version', self::SCHEMA_VERSION);
        $response->assertJsonPath('degraded_fallback_used', true);
        $response->assertJsonPath('error_envelope.error_code', 'OWN20_PROVIDER_UNAVAILABLE');
        $response->assertJsonPath('data.totals.subtotal', '750.00');
        $response->assertJsonPath('data.totals.tax_amount', '75.00');
        $response->assertJsonPath('data.totals.total', '825.00');

        $this->assertLessThan(
            500.0,
            $elapsedMs,
            sprintf('Expected degraded sidecar fallback < 500ms, got %.2fms.', $elapsedMs)
        );
    }

    /**
     * @return array<string, string>
     */
    private function headers(string $tenantId, string $role, ?string $idempotencyKey = null): array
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
    private function samplePayload(string $dealId): array
    {
        return [
            'schema_version' => self::SCHEMA_VERSION,
            'deal_id' => $dealId,
            'crm_provider' => 'salesforce',
            'deal_name' => 'Resilient Freight Systems Deal',
            'deal_stage' => 'closed_won',
            'customer_name' => 'Resilient Freight Systems Ltd',
            'customer_email' => 'ap@resilient-freight.example.com',
            'currency' => 'USD',
            'tax_rate_pct' => '10.00',
            'payment_terms_days' => 30,
            'source_text' => sprintf(
                'CRM Deal %s for Resilient Freight Systems Ltd. 3 Dispatch Modules @ 250.00 USD. Tax 10.00%%. Net 30.',
                $dealId
            ),
            'line_items' => [
                [
                    'description' => 'Dispatch Modules',
                    'quantity' => '3',
                    'unit_price' => '250.00',
                ],
            ],
            'metadata' => null,
        ];
    }
}
