<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\TsBillingMeteringStateRepository;
use Core\Ts\ChecksumChain;
use Core\Ts\CircuitBreaker;
use Core\Ts\FeatureFlags;
use Core\Ts\StateMachineCompiler;
use Core\Ts\TelemetryRingBuffer;
use Core\Ts\TenantAuthorizer;
use Core\Ts\TsBillingMeteringSidecarApiAdapter;
use Core\Ts\TsBillingMeteringSidecarApiSchema;
use Core\Ts\TsBillingMeteringSidecarApiService;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

/**
 * Service provider for Feature R20-F01 (TS Billing & Metering Sidecar API).
 */
class TsBillingMeteringServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/ts_billing_metering.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'ts_billing_metering');
        }

        $this->app->singleton(TsBillingMeteringSidecarApiSchema::class);
        $this->app->singleton(StateMachineCompiler::class);
        $this->app->singleton(ChecksumChain::class);
        $this->app->singleton(TelemetryRingBuffer::class);
        $this->app->singleton(FeatureFlags::class);
        $this->app->singleton(TenantAuthorizer::class);

        $this->app->singleton(CircuitBreaker::class, static function (): CircuitBreaker {
            /** @var array<string, mixed> $cbConfig */
            $cbConfig = (array) config('ts_billing_metering.circuit_breaker', []);

            return new CircuitBreaker(
                (int) ($cbConfig['failure_threshold'] ?? 5),
                (float) ($cbConfig['open_duration_seconds'] ?? 30.0),
                (float) ($cbConfig['health_probe_interval_seconds'] ?? 15.0)
            );
        });

        $this->app->singleton(TsBillingMeteringSidecarApiService::class);

        $this->app->singleton(
            TsBillingMeteringSidecarApiAdapter::class,
            static function (Application $app): TsBillingMeteringSidecarApiAdapter {
                /** @var array<string, mixed> $sidecarConfig */
                $sidecarConfig = (array) config('ts_billing_metering', []);

                return new TsBillingMeteringSidecarApiAdapter(
                    $sidecarConfig,
                    $app->make(CircuitBreaker::class)
                );
            }
        );

        $this->app->singleton(TsBillingMeteringStateRepository::class);
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f01.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
