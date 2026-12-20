<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch7\Controllers\F34PwaSyncController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F34 (Offline-First Responsive PWA & Push Alerts) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['pwa-sync', 'offline-first-responsive-pwa-push-alerts'] as $slug) {
            Route::post($slug, [F34PwaSyncController::class, 'execute']);
            Route::get($slug, [F34PwaSyncController::class, 'index']);
            Route::get($slug . '/{id}', [F34PwaSyncController::class, 'show']);
            Route::put($slug . '/{id}', [F34PwaSyncController::class, 'update']);
            Route::delete($slug . '/{id}', [F34PwaSyncController::class, 'destroy']);
        }
    });
