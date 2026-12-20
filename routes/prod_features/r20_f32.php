<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch7\Controllers\F32PluginRuntimeController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F32 (Sandboxed Plugin & Marketplace Hook Runtime) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['plugin-runtime', 'sandboxed-plugin-marketplace-hook-runtime'] as $slug) {
            Route::post($slug, [F32PluginRuntimeController::class, 'execute']);
            Route::get($slug, [F32PluginRuntimeController::class, 'index']);
            Route::get($slug . '/{id}', [F32PluginRuntimeController::class, 'show']);
            Route::put($slug . '/{id}', [F32PluginRuntimeController::class, 'update']);
            Route::delete($slug . '/{id}', [F32PluginRuntimeController::class, 'destroy']);
        }
    });
