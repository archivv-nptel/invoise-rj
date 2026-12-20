<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch7\Controllers\F31SovereignBundleController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F31 (Air-Gapped Sovereign Docker/Helm Bundle) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['sovereign-bundle', 'air-gapped-sovereign-docker-helm-bundle'] as $slug) {
            Route::post($slug, [F31SovereignBundleController::class, 'execute']);
            Route::get($slug, [F31SovereignBundleController::class, 'index']);
            Route::get($slug . '/{id}', [F31SovereignBundleController::class, 'show']);
            Route::put($slug . '/{id}', [F31SovereignBundleController::class, 'update']);
            Route::delete($slug . '/{id}', [F31SovereignBundleController::class, 'destroy']);
        }
    });
