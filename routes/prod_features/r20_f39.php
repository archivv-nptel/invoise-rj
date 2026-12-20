<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch8\Controllers\F39StandaloneDesktopController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F39 (Standalone Desktop Application) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['standalone-desktop', 'standalone-desktop-application'] as $slug) {
            Route::post($slug, [F39StandaloneDesktopController::class, 'execute']);
            Route::get($slug, [F39StandaloneDesktopController::class, 'index']);
            Route::get($slug . '/{id}', [F39StandaloneDesktopController::class, 'show']);
            Route::put($slug . '/{id}', [F39StandaloneDesktopController::class, 'update']);
            Route::delete($slug . '/{id}', [F39StandaloneDesktopController::class, 'destroy']);
        }
    });
