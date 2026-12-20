<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch3\Controllers\F11TelemetryHookController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F11 (R07 Telemetry, Error & Usage Metering Hook) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['telemetry-hook', 'r07-telemetry-error-usage-metering-hook'] as $slug) {
            Route::post($slug, [F11TelemetryHookController::class, 'execute']);
            Route::get($slug, [F11TelemetryHookController::class, 'index']);
            Route::get($slug . '/{id}', [F11TelemetryHookController::class, 'show']);
            Route::put($slug . '/{id}', [F11TelemetryHookController::class, 'update']);
            Route::delete($slug . '/{id}', [F11TelemetryHookController::class, 'destroy']);
        }
    });
