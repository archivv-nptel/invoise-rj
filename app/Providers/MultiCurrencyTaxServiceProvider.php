<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\MultiCurrencyTaxStateRepository;
use Core\MultiCurrency\CircuitBreaker;
use Core\MultiCurrency\DeterministicMemoCache;
use Core\MultiCurrency\FeatureFlags;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstAdapter;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstSchema;
use Core\MultiCurrency\MultiCurrencyAutomatedTaxGstService;
use Core\MultiCurrency\TelemetryRingBuffer;
use Core\MultiCurrency\TenantAuthorizer;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

/**
 * Service provider registering Feature R20-F02 (Multi-Currency & Automated Tax/GST)
 * core singletons, adapter, repository, and versioned API routes.
 */
class MultiCurrencyTaxServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(base_path('config/multi_currency_tax.php'), 'multi_currency_tax');

        $this->app->singleton(MultiCurrencyAutomatedTaxGstSchema::class, static function (): MultiCurrencyAutomatedTaxGstSchema {
            return new MultiCurrencyAutomatedTaxGstSchema();
        });

        $this->app->singleton(DeterministicMemoCache::class, static function (): DeterministicMemoCache {
            return new DeterministicMemoCache();
        });

        $this->app->singleton(TelemetryRingBuffer::class, static function (): TelemetryRingBuffer {
            return new TelemetryRingBuffer();
        });

        $this->app->singleton(FeatureFlags::class, static function (): FeatureFlags {
            return new FeatureFlags();
        });

        $this->app->singleton(CircuitBreaker::class, static function (): CircuitBreaker {
            /** @var array<string, mixed> $cbConfig */
            $cbConfig = (array) config('multi_currency_tax.circuit_breaker', []);

            return new CircuitBreaker(
                (int) ($cbConfig['failure_threshold'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CB_FAILURE_THRESHOLD),
                (float) ($cbConfig['open_timeout_seconds'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CB_OPEN_TIMEOUT_SECONDS),
                (float) ($cbConfig['health_probe_interval_seconds'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CB_HEALTH_PROBE_INTERVAL_SECONDS)
            );
        });

        $this->app->singleton(TenantAuthorizer::class, static function (): TenantAuthorizer {
            return new TenantAuthorizer();
        });

        $this->app->singleton(MultiCurrencyAutomatedTaxGstService::class, static function (Application $app): MultiCurrencyAutomatedTaxGstService {
            return new MultiCurrencyAutomatedTaxGstService(
                schema: $app->make(MultiCurrencyAutomatedTaxGstSchema::class),
                cache: $app->make(DeterministicMemoCache::class),
                telemetryBuffer: $app->make(TelemetryRingBuffer::class),
                featureFlags: $app->make(FeatureFlags::class)
            );
        });

        $this->app->singleton(MultiCurrencyAutomatedTaxGstAdapter::class, static function (Application $app): MultiCurrencyAutomatedTaxGstAdapter {
            /** @var array<string, mixed> $config */
            $config = (array) config('multi_currency_tax', []);
            /** @var array<string, mixed> $cbConfig */
            $cbConfig = (array) ($config['circuit_breaker'] ?? []);

            $adapterConfig = [
                'mode' => (string) ($config['mode'] ?? MultiCurrencyAutomatedTaxGstAdapter::MODE_STANDALONE_L1),
                'endpoint' => (string) ($config['endpoint'] ?? ''),
                'require_mtls' => (bool) ($config['require_mtls'] ?? false),
                'cert_path' => (string) ($config['cert_path'] ?? ''),
                'key_path' => (string) ($config['key_path'] ?? ''),
                'ca_path' => (string) ($config['ca_path'] ?? ''),
                'connect_timeout_ms' => (int) ($config['connect_timeout_ms'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CONNECT_TIMEOUT_MS),
                'sync_timeout_ms' => (int) ($config['sync_timeout_ms'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_SYNC_TIMEOUT_MS),
                'media_pdf_timeout_ms' => (int) ($config['media_pdf_timeout_ms'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_MEDIA_PDF_TIMEOUT_MS),
                'max_retries' => (int) ($config['max_retries'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_MAX_RETRIES),
                'circuit_breaker_failure_threshold' => (int) ($cbConfig['failure_threshold'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CB_FAILURE_THRESHOLD),
                'circuit_breaker_open_timeout_seconds' => (float) ($cbConfig['open_timeout_seconds'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CB_OPEN_TIMEOUT_SECONDS),
                'circuit_breaker_health_probe_interval_seconds' => (float) ($cbConfig['health_probe_interval_seconds'] ?? MultiCurrencyAutomatedTaxGstAdapter::DEFAULT_CB_HEALTH_PROBE_INTERVAL_SECONDS),
                'allowed_hosts' => is_array($config['allowed_hosts'] ?? null) ? $config['allowed_hosts'] : [],
            ];

            return new MultiCurrencyAutomatedTaxGstAdapter(
                $adapterConfig,
                $app->make(CircuitBreaker::class)
            );
        });

        $this->app->singleton(MultiCurrencyTaxStateRepository::class, static function (): MultiCurrencyTaxStateRepository {
            return new MultiCurrencyTaxStateRepository();
        });
    }

    public function boot(): void
    {
        Route::prefix('api/v2/invoise_rj/multi-currency-automated-tax-gst')
            ->middleware('api')
            ->group(base_path('routes/r20_f02.php'));
    }
}
