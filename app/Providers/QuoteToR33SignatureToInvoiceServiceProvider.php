<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\QuoteToR33SignatureToInvoiceStateRepository;
use Core\QuoteToR33\ChecksumChain;
use Core\QuoteToR33\CircuitBreaker;
use Core\QuoteToR33\CostBasedQueryPlanner;
use Core\QuoteToR33\CursorPaginator;
use Core\QuoteToR33\FeatureFlags;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceAdapter;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceSchema;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceService;
use Core\QuoteToR33\ReciprocalRankFusion;
use Core\QuoteToR33\TelemetryRingBuffer;
use Core\QuoteToR33\TenantAuthorizer;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class QuoteToR33SignatureToInvoiceServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            base_path('config/quote_to_r33_signature_to_invoice.php'),
            'quote_to_r33_signature_to_invoice'
        );

        $this->app->singleton(QuoteToR33SignatureToInvoiceStateRepository::class);

        $this->app->singleton(QuoteToR33SignatureToInvoiceAdapter::class, function ($app): QuoteToR33SignatureToInvoiceAdapter {
            /** @var array<string, mixed> $cfg */
            $cfg = (array) $app['config']->get('quote_to_r33_signature_to_invoice', []);
            /** @var array<string, mixed> $cbCfg */
            $cbCfg = (array) ($cfg['circuit_breaker'] ?? []);
            /** @var array<string, mixed> $sidecarCfg */
            $sidecarCfg = (array) ($cfg['sidecar'] ?? []);

            $cb = new CircuitBreaker(
                (int) ($cbCfg['failure_threshold'] ?? 5),
                (int) ($cbCfg['recovery_window_seconds'] ?? 30)
            );

            return new QuoteToR33SignatureToInvoiceAdapter($sidecarCfg, $cb);
        });

        $this->app->singleton(QuoteToR33SignatureToInvoiceService::class, function ($app): QuoteToR33SignatureToInvoiceService {
            /** @var array<string, mixed> $cfg */
            $cfg = (array) $app['config']->get('quote_to_r33_signature_to_invoice', []);

            $flags = new FeatureFlags([
                'r20_f06_enabled' => (bool) ($cfg['enabled'] ?? true),
                'r20_f06_offline_fallback' => (bool) ($cfg['offline_fallback'] ?? true),
                'r20_f06_spill_to_disk_enabled' => (bool) ($cfg['spill_to_disk_enabled'] ?? true),
                'r20_f06_rrf_enabled' => (bool) ($cfg['rrf_enabled'] ?? true),
                'r20_f06_bitmap_prefilter_enabled' => (bool) ($cfg['bitmap_prefilter_enabled'] ?? true),
            ]);

            return new QuoteToR33SignatureToInvoiceService(
                $app->make(QuoteToR33SignatureToInvoiceStateRepository::class),
                $app->make(QuoteToR33SignatureToInvoiceAdapter::class),
                new QuoteToR33SignatureToInvoiceSchema(),
                new CostBasedQueryPlanner(
                    (int) ($cfg['memory_ceiling_bytes'] ?? CostBasedQueryPlanner::HARD_MEMORY_CEILING_BYTES),
                    (bool) ($cfg['spill_to_disk_enabled'] ?? true)
                ),
                new ReciprocalRankFusion((int) ($cfg['rrf_k'] ?? 60)),
                new CursorPaginator((string) ($cfg['cursor_secret'] ?? 'r20-f06-default-cursor-secret')),
                new TenantAuthorizer(),
                new ChecksumChain(),
                $flags,
                new TelemetryRingBuffer(256)
            );
        });
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f06.php');
        if (file_exists($routesPath)) {
            Route::middleware('api')->group($routesPath);
        }
    }
}
