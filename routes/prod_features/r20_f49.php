<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch10\Controllers\F49ProrationRebuilderController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F49 (Mid-Cycle Proration & Backdated Rebuilder) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['proration-rebuilder', 'mid-cycle-proration-backdated-rebuilder'] as $slug) {
            Route::post($slug, [F49ProrationRebuilderController::class, 'execute']);
            Route::get($slug, [F49ProrationRebuilderController::class, 'index']);
            Route::get($slug . '/{id}', [F49ProrationRebuilderController::class, 'show']);
            Route::put($slug . '/{id}', [F49ProrationRebuilderController::class, 'update']);
            Route::delete($slug . '/{id}', [F49ProrationRebuilderController::class, 'destroy']);
        }
    });
