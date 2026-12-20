<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch14\Controllers\F68RetainerBurndownController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F68 (Milestone, Progress & Retainer Burn-Down) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['retainer-burndown', 'milestone-progress-retainer-burn-down'] as $slug) {
            Route::post($slug, [F68RetainerBurndownController::class, 'execute']);
            Route::get($slug, [F68RetainerBurndownController::class, 'index']);
            Route::get($slug . '/{id}', [F68RetainerBurndownController::class, 'show']);
            Route::put($slug . '/{id}', [F68RetainerBurndownController::class, 'update']);
            Route::delete($slug . '/{id}', [F68RetainerBurndownController::class, 'destroy']);
        }
    });
