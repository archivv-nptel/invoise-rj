<?php

declare(strict_types=1);

namespace App\Providers;

use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Security\InvoiseAuthGuard;
use Illuminate\Support\ServiceProvider;

/**
 * Dynamic zero-collision service provider for all isolated R20-F01..R20-F80 feature branches.
 * Automatically discovers and loads every route file placed in routes/prod_features/*.php.
 */
final class ProdFeatureRegistryServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(InvoiseAuthGuard::class, static fn (): InvoiseAuthGuard => new InvoiseAuthGuard());

        $this->app->singleton(TenantResilienceGuard::class, static function (): TenantResilienceGuard {
            return new TenantResilienceGuard(
                circuitThreshold: (int) config('invoise_security.circuit_breaker_threshold', 5),
                circuitWindowSeconds: (int) config('invoise_security.circuit_breaker_window_seconds', 30),
                rateLimitPerMinute: (int) config('invoise_security.rate_limit_per_minute', 120),
            );
        });
    }

    public function boot(): void
    {
        $routeDir = base_path('routes/prod_features');
        if (!is_dir($routeDir)) {
            return;
        }

        $files = glob($routeDir . '/*.php');
        if (!is_array($files)) {
            return;
        }

        sort($files);
        foreach ($files as $routeFile) {
            $this->loadRoutesFrom($routeFile);
        }
    }
}
