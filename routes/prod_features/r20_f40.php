<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch8\Controllers\F40PlatformIntegrationController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F40 (Final Platform Integration) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['platform-integration', 'final-platform-integration'] as $slug) {
            Route::post($slug, [F40PlatformIntegrationController::class, 'execute']);
            Route::get($slug, [F40PlatformIntegrationController::class, 'index']);
            Route::get($slug . '/{id}', [F40PlatformIntegrationController::class, 'show']);
            Route::put($slug . '/{id}', [F40PlatformIntegrationController::class, 'update']);
            Route::delete($slug . '/{id}', [F40PlatformIntegrationController::class, 'destroy']);
        }
    });
