<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch15\Controllers\F73UsageGaugeWidgetsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F73 (Embedded White-Label Usage-Gauge Widgets) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['usage-gauge-widgets', 'embedded-white-label-usage-gauge-widgets'] as $slug) {
            Route::post($slug, [F73UsageGaugeWidgetsController::class, 'execute']);
            Route::get($slug, [F73UsageGaugeWidgetsController::class, 'index']);
            Route::get($slug . '/{id}', [F73UsageGaugeWidgetsController::class, 'show']);
            Route::put($slug . '/{id}', [F73UsageGaugeWidgetsController::class, 'update']);
            Route::delete($slug . '/{id}', [F73UsageGaugeWidgetsController::class, 'destroy']);
        }
    });
