<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\R26CrmSyncStateRepository;
use Core\R26\CircuitBreaker;
use Core\R26\R26CrmDealToInvoiceAutoSyncAdapter;
use Core\R26\R26CrmDealToInvoiceAutoSyncService;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

class R26CrmSyncServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            base_path('config/r26_crm_sync.php'),
            'r26_crm_sync'
        );

        $this->app->singleton(CircuitBreaker::class, static function (): CircuitBreaker {
            $cbConfig = config('r26_crm_sync.circuit_breaker', []);
            if (!is_array($cbConfig)) {
                $cbConfig = [];
            }

            return new CircuitBreaker(
                failureThreshold: (int) ($cbConfig['failure_threshold'] ?? 5),
                openTimeoutSeconds: (float) ($cbConfig['open_timeout_seconds'] ?? 30.0),
                healthProbeIntervalSeconds: (float) ($cbConfig['health_probe_interval_seconds'] ?? 15.0)
            );
        });

        $this->app->singleton(
            R26CrmDealToInvoiceAutoSyncAdapter::class,
            static function (Application $app): R26CrmDealToInvoiceAutoSyncAdapter {
                $cfg = config('r26_crm_sync', []);
                if (!is_array($cfg)) {
                    $cfg = [];
                }

                $allowedHosts = [];
                if (is_array($cfg['allowed_hosts'] ?? null)) {
                    foreach ($cfg['allowed_hosts'] as $host) {
                        if (is_string($host) && trim($host) !== '') {
                            $allowedHosts[] = trim($host);
                        }
                    }
                }

                $mtls = is_array($cfg['mtls'] ?? null) ? $cfg['mtls'] : [];
                $endpoint = is_string($cfg['endpoint'] ?? null) && trim($cfg['endpoint']) !== ''
                    ? trim($cfg['endpoint'])
                    : null;

                return new R26CrmDealToInvoiceAutoSyncAdapter(
                    mode: (string) ($cfg['mode'] ?? R26CrmDealToInvoiceAutoSyncAdapter::MODE_STANDALONE_L1),
                    endpoint: $endpoint,
                    allowedHosts: $allowedHosts,
                    connectTimeoutMs: (int) ($cfg['connect_timeout_ms'] ?? 500),
                    syncTimeoutMs: (int) ($cfg['sync_timeout_ms'] ?? 900),
                    maxRetries: (int) ($cfg['max_retries'] ?? 3),
                    mtls: $mtls,
                    circuitBreaker: $app->make(CircuitBreaker::class)
                );
            }
        );

        $this->app->singleton(R26CrmSyncStateRepository::class, static function (): R26CrmSyncStateRepository {
            return new R26CrmSyncStateRepository();
        });

        $this->app->singleton(
            R26CrmDealToInvoiceAutoSyncService::class,
            static function (): R26CrmDealToInvoiceAutoSyncService {
                return new R26CrmDealToInvoiceAutoSyncService();
            }
        );
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f04.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
