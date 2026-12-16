<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\Automated\AutomatedBankFeedReconciliationAdapter;
use Core\Automated\ExponentialJitterBackoff;
use Core\Automated\TargetCircuitBreakerRegistry;
use Tests\TestCase;

final class AutomatedBankFeedReconciliationResilienceTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        if (!\Illuminate\Support\Facades\Schema::hasTable('invoise_rj_core_f07_state_f07')) {
            $files = glob(database_path('migrations/*invoise_rj_core_f07_state_f07*.php')) ?: [];
            if ($files !== []) {
                $migration = require $files[0];
                if (is_object($migration) && method_exists($migration, 'up')) {
                    $migration->up();
                }
            }
        }
        \Illuminate\Support\Facades\DB::table('invoise_rj_core_f07_state_f07')->delete();
    }

    private const BASE_URI = '/api/v2/invoise_rj/automated-bank-feed-reconciliation';
    private const TENANT_ID = 'tenant-r20-f07-resilience';

    /**
     * @return array<string, mixed>
     */
    private function executePayload(): array
    {
        return [
            'bank_account_id' => 'ACCT-01',
            'currency' => 'USD',
            'target' => 'einvoice-svc',
            'transactions' => [
                [
                    'id' => 'TX-1',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'reference' => 'INV-1001',
                    'booked_at' => '2026-12-15',
                ],
            ],
            'invoices' => [
                [
                    'id' => 'INV-ID-1',
                    'invoice_number' => 'INV-1001',
                    'amount_cents' => 10000,
                    'currency' => 'USD',
                    'issued_at' => '2026-12-10',
                ],
            ],
        ];
    }

    private function bindFailingAdapter(bool $offlineFallback): void
    {
        config(['automated_bank_feed_reconciliation.offline_fallback' => $offlineFallback]);

        $adapter = new AutomatedBankFeedReconciliationAdapter(
            config: [
                'endpoint_url' => 'https://bank-feed.meridian.example/v2/reconcile',
                'mtls_enabled' => false,
                'offline_fallback' => $offlineFallback,
            ],
            circuitBreakers: new TargetCircuitBreakerRegistry(1, 30),
            backoff: new ExponentialJitterBackoff(1, 5, 1),
            transport: static function (): never {
                throw new \RuntimeException('Simulated bank feed provider outage [SES-2]');
            },
        );

        $this->app->instance(AutomatedBankFeedReconciliationAdapter::class, $adapter);
    }

    public function testDeterministicSes2FallbackReturns201DegradedFallbackUnder500msWhenEnabled(): void
    {
        $this->bindFailingAdapter(true);

        $startNs = hrtime(true);
        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => self::TENANT_ID,
            'X-Scopes' => 'r20:f07:execute r20:f07:read',
            'Idempotency-Key' => 'idem-ses2-enabled-001',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000.0;

        $response->assertStatus(201);
        $response->assertJsonPath('status_code', 201);
        $response->assertJsonPath('degraded', true);
        $response->assertJsonPath('error_code', 'OWN20_PROVIDER_UNAVAILABLE');
        $response->assertJsonPath('record.status', 'DEGRADED_FALLBACK');

        self::assertLessThan(
            500.0,
            $elapsedMs,
            sprintf('Expected [SES-2] degraded fallback < 500ms, measured %.2fms.', $elapsedMs),
        );
    }

    public function testProviderUnavailableReturns503WhenOfflineFallbackIsDisabled(): void
    {
        $this->bindFailingAdapter(false);

        $response = $this->withHeaders([
            'Accept' => 'application/json',
            'X-Tenant-Id' => self::TENANT_ID,
            'X-Scopes' => 'r20:f07:execute r20:f07:read',
            'Idempotency-Key' => 'idem-ses2-disabled-001',
        ])->postJson(self::BASE_URI . '/execute', $this->executePayload());

        $response->assertStatus(503);
    }
}
