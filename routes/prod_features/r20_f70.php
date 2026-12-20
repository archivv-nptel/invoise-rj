<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch14\Controllers\F70PricingSimulatorController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F70 (Historical Usage Pricing-Model Simulator) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['pricing-simulator', 'historical-usage-pricing-model-simulator'] as $slug) {
            Route::post($slug, [F70PricingSimulatorController::class, 'execute']);
            Route::get($slug, [F70PricingSimulatorController::class, 'index']);
            Route::get($slug . '/{id}', [F70PricingSimulatorController::class, 'show']);
            Route::put($slug . '/{id}', [F70PricingSimulatorController::class, 'update']);
            Route::delete($slug . '/{id}', [F70PricingSimulatorController::class, 'destroy']);
        }
    });
