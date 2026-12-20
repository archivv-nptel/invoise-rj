<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch10\Controllers\F47HybridPricingDslController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F47 (Hybrid Seat + Usage + Min-Commit Pricing DSL Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['hybrid-pricing-dsl', 'hybrid-seat-usage-min-commit-pricing-dsl'] as $slug) {
            Route::post($slug, [F47HybridPricingDslController::class, 'execute']);
            Route::get($slug, [F47HybridPricingDslController::class, 'index']);
            Route::get($slug . '/{id}', [F47HybridPricingDslController::class, 'show']);
            Route::put($slug . '/{id}', [F47HybridPricingDslController::class, 'update']);
            Route::delete($slug . '/{id}', [F47HybridPricingDslController::class, 'destroy']);
        }
    });
