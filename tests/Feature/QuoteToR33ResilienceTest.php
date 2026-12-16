<?php

declare(strict_types=1);

namespace Tests\Feature;

use Core\QuoteToR33\CircuitBreaker;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceAdapter;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceService;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use RuntimeException;
use Tests\TestCase;

final class QuoteToR33ResilienceTest extends TestCase
{
    private const BASE_URL = '/api/v2/invoise_rj/quote-to-r33-signature-to-invoice';
    private const STATE_TABLE = 'invoise_rj_core_f06_state_f06';

    protected function setUp(): void
    {
        parent::setUp();
        $this->ensureStateTableMigrated();
    }

    protected function tearDown(): void
    {
        if (Schema::hasTable(self::STATE_TABLE)) {
            DB::table(self::STATE_TABLE)->delete();
        }
        parent::tearDown();
    }

    /**
     * @return array<string, mixed>
     */
    private function validExecutePayload(string $quoteId): array
    {
        return [
            'quote_id' => $quoteId,
            'client_id' => 'CLIENT-OPS-01',
            'currency' => 'USD',
            'r33_signer_email' => 'ops@acme.example.com',
            'line_items' => [
                ['description' => 'Resilience Test Item', 'quantity' => 1, 'unit_price' => 640.00],
            ],
        ];
    }

    public function testDeterministicSes2FallbackReturns201DegradedWithin500Ms(): void
    {
        $this->bindFailingAdapterWithFallback(true);

        $startedAt = hrtime(true);

        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload('Q-RESILIENCE-001'),
            [
                'X-Tenant-Id' => 'tenant-resilience-01',
                'Idempotency-Key' => 'idem-ses2-fallback-001',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
                'X-Correlation-Id' => 'corr-ses2-fallback-001',
            ]
        );

        $elapsedMs = (hrtime(true) - $startedAt) / 1_000_000.0;

        $response->assertStatus(201);
        self::assertTrue((bool) $response->json('degraded'));
        self::assertSame('DEGRADED_FALLBACK', $response->json('record.status'));
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $response->json('error_code'));
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $response->json('record.audit_checksum'));
        self::assertLessThan(500.0, $elapsedMs, sprintf('Degraded [SES-2] fallback took %.2fms, expected < 500ms', $elapsedMs));
    }

    public function testDisabledOfflineFallbackReturns503WithProviderUnavailableOnAdapterFailure(): void
    {
        $this->bindFailingAdapterWithFallback(false);

        $response = $this->postJson(
            self::BASE_URL . '/execute',
            $this->validExecutePayload('Q-RESILIENCE-002'),
            [
                'X-Tenant-Id' => 'tenant-resilience-02',
                'Idempotency-Key' => 'idem-ses2-disabled-002',
                'X-Tenant-Scopes' => 'r20:f06:execute,r20:f06:query',
                'X-Correlation-Id' => 'corr-ses2-disabled-002',
            ]
        );

        $response->assertStatus(503);
        self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $response->json('error_code'));
    }

    private function bindFailingAdapterWithFallback(bool $offlineFallbackEnabled): void
    {
        config(['quote_to_r33_signature_to_invoice.offline_fallback' => $offlineFallbackEnabled]);

        $failingAdapter = new QuoteToR33SignatureToInvoiceAdapter(
            [
                'sidecar_endpoint' => 'https://r33.meridian.example.com',
                'standalone_mode' => false,
            ],
            new CircuitBreaker(5, 60),
            static function (string $url, array $payload, array $headers): array {
                throw new RuntimeException('Simulated R33 sidecar outage');
            }
        );

        $this->app->instance(QuoteToR33SignatureToInvoiceAdapter::class, $failingAdapter);
        $this->app->forgetInstance(QuoteToR33SignatureToInvoiceService::class);
    }

    private function ensureStateTableMigrated(): void
    {
        if (Schema::hasTable(self::STATE_TABLE)) {
            return;
        }

        $migrationFiles = glob(database_path('migrations/*invoise_rj_core_f06_state_f06*.php')) ?: [];
        if ($migrationFiles !== []) {
            $migration = require $migrationFiles[0];
            if (is_object($migration) && method_exists($migration, 'up')) {
                $migration->up();
            }
        }
    }
}
