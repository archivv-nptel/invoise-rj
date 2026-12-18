<?php

declare(strict_types=1);

namespace App\Providers;

use Ai\Router\ChecksumChain;
use Ai\Router\DlpGuardrailScanner;
use Ai\Router\ParetoModelRouter;
use Ai\Router\R38UnifiedAiRouterDlpGuardrailsAdapter;
use Ai\Router\R38UnifiedAiRouterDlpGuardrailsSchema;
use Ai\Router\R38UnifiedAiRouterDlpGuardrailsService;
use Ai\Router\TenantAuthorizer;
use App\Repositories\AiRoutingTraceF10Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

final class R38UnifiedAiRouterServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            base_path('config/r38_unified_ai_router.php'),
            'r38_unified_ai_router'
        );

        $this->app->singleton(ChecksumChain::class, static fn (): ChecksumChain => new ChecksumChain());
        $this->app->singleton(TenantAuthorizer::class, static fn (): TenantAuthorizer => new TenantAuthorizer());
        $this->app->singleton(DlpGuardrailScanner::class, static fn (): DlpGuardrailScanner => new DlpGuardrailScanner());
        $this->app->singleton(
            R38UnifiedAiRouterDlpGuardrailsSchema::class,
            static fn (): R38UnifiedAiRouterDlpGuardrailsSchema => new R38UnifiedAiRouterDlpGuardrailsSchema()
        );
        $this->app->singleton(
            AiRoutingTraceF10Repository::class,
            static fn (): AiRoutingTraceF10Repository => new AiRoutingTraceF10Repository()
        );

        $this->app->singleton(ParetoModelRouter::class, static function (): ParetoModelRouter {
            $rawCatalog = config('r38_unified_ai_router.catalog');
            if (is_array($rawCatalog) && $rawCatalog !== [] && array_is_list($rawCatalog)) {
                /** @var list<array{id: string, provider: string, cost_per_1k: float, p95_latency_ms: float, quality_score: float, max_tokens: int, supports_tools: bool, degraded_safe: bool}> $rawCatalog */
                return new ParetoModelRouter($rawCatalog);
            }

            return new ParetoModelRouter();
        });

        $this->app->singleton(
            R38UnifiedAiRouterDlpGuardrailsAdapter::class,
            static function (): R38UnifiedAiRouterDlpGuardrailsAdapter {
                $rawConfig = config('r38_unified_ai_router', []);
                /** @var array<string, mixed> $adapterConfig */
                $adapterConfig = is_array($rawConfig) ? $rawConfig : [];

                return new R38UnifiedAiRouterDlpGuardrailsAdapter($adapterConfig);
            }
        );

        $this->app->singleton(
            R38UnifiedAiRouterDlpGuardrailsService::class,
            static function (Application $app): R38UnifiedAiRouterDlpGuardrailsService {
                return new R38UnifiedAiRouterDlpGuardrailsService(
                    $app->make(ParetoModelRouter::class),
                    $app->make(DlpGuardrailScanner::class),
                    $app->make(ChecksumChain::class),
                    $app->make(TenantAuthorizer::class),
                    $app->make(R38UnifiedAiRouterDlpGuardrailsSchema::class),
                    $app->make(R38UnifiedAiRouterDlpGuardrailsAdapter::class),
                    $app->make(AiRoutingTraceF10Repository::class)
                );
            }
        );
    }

    public function boot(): void
    {
        $routesFile = base_path('routes/r20_f10.php');
        if (is_file($routesFile)) {
            $this->loadRoutesFrom($routesFile);
        }
    }
}
