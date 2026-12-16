<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\RecurringDunningStateRepository;
use Core\Recurring\CircuitBreaker;
use Core\Recurring\RecurringSubscriptionUsageDunningAdapter;
use Core\Recurring\RecurringSubscriptionUsageDunningService;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class RecurringDunningServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/recurring_dunning.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'recurring_dunning');
        }

        $this->app->singleton(CircuitBreaker::class, static function (): CircuitBreaker {
            return new CircuitBreaker(
                failureThreshold: (int) config('recurring_dunning.circuit_breaker.failure_threshold', 5),
                openTimeoutSeconds: (float) config('recurring_dunning.circuit_breaker.open_seconds', 30),
                healthProbeIntervalSeconds: (float) config('recurring_dunning.circuit_breaker.health_probe_seconds', 15),
            );
        });

        $this->app->singleton(
            RecurringSubscriptionUsageDunningAdapter::class,
            static function (Application $app): RecurringSubscriptionUsageDunningAdapter {
                $endpoint = config('recurring_dunning.sidecar.endpoint');
                $rawAllowedHosts = config('recurring_dunning.sidecar.allowed_hosts', []);
                $allowedHosts = is_array($rawAllowedHosts)
                    ? array_values(array_filter(array_map('strval', $rawAllowedHosts), static fn (string $host): bool => trim($host) !== ''))
                    : [];

                $rawMtls = config('recurring_dunning.sidecar.mtls', []);
                /** @var array{client_cert_path?: ?string, client_key_path?: ?string, ca_bundle_path?: ?string} $mtls */
                $mtls = is_array($rawMtls) ? $rawMtls : [];

                return new RecurringSubscriptionUsageDunningAdapter(
                    mode: (string) config(
                        'recurring_dunning.sidecar.mode',
                        RecurringSubscriptionUsageDunningAdapter::MODE_STANDALONE_L1
                    ),
                    endpoint: is_string($endpoint) && trim($endpoint) !== '' ? trim($endpoint) : null,
                    allowedHosts: $allowedHosts,
                    connectTimeoutMs: (int) config(
                        'recurring_dunning.sidecar.connect_timeout_ms',
                        RecurringSubscriptionUsageDunningAdapter::DEFAULT_CONNECT_TIMEOUT_MS
                    ),
                    syncTimeoutMs: (int) config(
                        'recurring_dunning.sidecar.sync_timeout_ms',
                        RecurringSubscriptionUsageDunningAdapter::DEFAULT_SYNC_TIMEOUT_MS
                    ),
                    mediaPdfTimeoutMs: (int) config(
                        'recurring_dunning.sidecar.media_pdf_timeout_ms',
                        RecurringSubscriptionUsageDunningAdapter::DEFAULT_MEDIA_PDF_TIMEOUT_MS
                    ),
                    maxRetries: (int) config(
                        'recurring_dunning.sidecar.max_retries',
                        RecurringSubscriptionUsageDunningAdapter::DEFAULT_MAX_RETRIES
                    ),
                    mtls: $mtls,
                    circuitBreaker: $app->make(CircuitBreaker::class),
                );
            }
        );

        $this->app->singleton(
            RecurringDunningStateRepository::class,
            static fn (): RecurringDunningStateRepository => new RecurringDunningStateRepository()
        );

        $this->app->singleton(
            RecurringSubscriptionUsageDunningService::class,
            static function (): RecurringSubscriptionUsageDunningService {
                return new RecurringSubscriptionUsageDunningService(
                    telemetryBuffer: new \Core\Recurring\TelemetryRingBuffer(
                        (int) config('recurring_dunning.telemetry.buffer_capacity', 1000)
                    ),
                );
            }
        );
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f03.php');
        if (!is_file($routesPath) || $this->app->routesAreCached()) {
            return;
        }

        $rawMiddleware = config('recurring_dunning.middleware', ['api']);
        $middleware = is_array($rawMiddleware)
            ? array_values(array_filter(array_map('strval', $rawMiddleware), static fn (string $m): bool => trim($m) !== ''))
            : [(string) $rawMiddleware];

        if ($middleware === []) {
            $middleware = ['api'];
        }

        Route::middleware($middleware)->group($routesPath);
    }
}
