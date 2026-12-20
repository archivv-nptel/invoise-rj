<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch8\Controllers\F38StandaloneWebController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F38 (Standalone Web Application) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['standalone-web', 'standalone-web-application'] as $slug) {
            Route::post($slug, [F38StandaloneWebController::class, 'execute']);
            Route::get($slug, [F38StandaloneWebController::class, 'index']);
            Route::get($slug . '/{id}', [F38StandaloneWebController::class, 'show']);
            Route::put($slug . '/{id}', [F38StandaloneWebController::class, 'update']);
            Route::delete($slug . '/{id}', [F38StandaloneWebController::class, 'destroy']);
        }
    });
