<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch5\Controllers\F23EmbeddedAnalyticsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F23 (R37 Embedded Analytics & Executive Dashboards) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['embedded-analytics', 'r37-embedded-analytics-executive-dashboards'] as $slug) {
            Route::post($slug, [F23EmbeddedAnalyticsController::class, 'execute']);
            Route::get($slug, [F23EmbeddedAnalyticsController::class, 'index']);
            Route::get($slug . '/{id}', [F23EmbeddedAnalyticsController::class, 'show']);
            Route::put($slug . '/{id}', [F23EmbeddedAnalyticsController::class, 'update']);
            Route::delete($slug . '/{id}', [F23EmbeddedAnalyticsController::class, 'destroy']);
        }
    });
