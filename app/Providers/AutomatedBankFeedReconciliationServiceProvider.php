<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\AutomatedBankFeedReconciliationStateRepository;
use Core\Automated\AutomatedBankFeedReconciliationAdapter;
use Core\Automated\AutomatedBankFeedReconciliationSchema;
use Core\Automated\AutomatedBankFeedReconciliationService;
use Core\Automated\BankFeedReconciler;
use Core\Automated\ChecksumChain;
use Core\Automated\DurableReconciliationQueue;
use Core\Automated\ExponentialJitterBackoff;
use Core\Automated\FeatureFlags;
use Core\Automated\TargetCircuitBreakerRegistry;
use Core\Automated\TelemetryRingBuffer;
use Core\Automated\TenantAuthorizer;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class AutomatedBankFeedReconciliationServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            base_path('config/automated_bank_feed_reconciliation.php'),
            'automated_bank_feed_reconciliation'
        );

        $this->app->singleton(AutomatedBankFeedReconciliationStateRepository::class);
        $this->app->singleton(DurableReconciliationQueue::class);

        $this->app->singleton(AutomatedBankFeedReconciliationAdapter::class, function ($app): AutomatedBankFeedReconciliationAdapter {
            /** @var array<string, mixed> $cfg */
            $cfg = (array) $app['config']->get('automated_bank_feed_reconciliation', []);
            /** @var array<string, mixed> $cbCfg */
            $cbCfg = (array) ($cfg['circuit_breaker'] ?? []);
            /** @var array<string, mixed> $backoffCfg */
            $backoffCfg = (array) ($cfg['backoff'] ?? []);
            /** @var array<string, mixed> $sidecarCfg */
            $sidecarCfg = (array) ($cfg['sidecar'] ?? []);

            $registry = new TargetCircuitBreakerRegistry(
                (int) ($cbCfg['failure_threshold'] ?? 5),
                (int) ($cbCfg['recovery_window_seconds'] ?? 30)
            );
            $backoff = new ExponentialJitterBackoff(
                (int) ($backoffCfg['base_delay_ms'] ?? 100),
                (int) ($backoffCfg['max_delay_ms'] ?? 5000),
                (int) ($backoffCfg['max_attempts'] ?? 3)
            );

            return new AutomatedBankFeedReconciliationAdapter($sidecarCfg, $registry, $backoff);
        });

        $this->app->singleton(AutomatedBankFeedReconciliationService::class, function ($app): AutomatedBankFeedReconciliationService {
            /** @var array<string, mixed> $cfg */
            $cfg = (array) $app['config']->get('automated_bank_feed_reconciliation', []);

            $flags = new FeatureFlags([
                'r20_f07_enabled' => (bool) ($cfg['enabled'] ?? true),
                'r20_f07_offline_fallback' => (bool) ($cfg['offline_fallback'] ?? true),
                'r20_f07_auto_reconcile' => (bool) ($cfg['auto_reconcile'] ?? true),
                'r20_f07_dlq_enabled' => (bool) ($cfg['dlq_enabled'] ?? true),
                'r20_f07_per_target_cb' => (bool) ($cfg['per_target_cb'] ?? true),
            ]);

            return new AutomatedBankFeedReconciliationService(
                $app->make(AutomatedBankFeedReconciliationStateRepository::class),
                $app->make(AutomatedBankFeedReconciliationAdapter::class),
                new AutomatedBankFeedReconciliationSchema(),
                new BankFeedReconciler(),
                $app->make(DurableReconciliationQueue::class),
                new TenantAuthorizer(),
                new ChecksumChain(),
                $flags,
                new TelemetryRingBuffer(1000)
            );
        });
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f07.php');
        if (file_exists($routesPath)) {
            Route::middleware('api')->group($routesPath);
        }
    }
}
