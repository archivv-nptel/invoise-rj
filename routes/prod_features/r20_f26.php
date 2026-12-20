<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch6\Controllers\F26EmailEdgeController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F26 (R25 Branded Email Edge & Inbound Reply Pipe) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['email-edge', 'r25-branded-email-edge-inbound-reply-pipe'] as $slug) {
            Route::post($slug, [F26EmailEdgeController::class, 'execute']);
            Route::get($slug, [F26EmailEdgeController::class, 'index']);
            Route::get($slug . '/{id}', [F26EmailEdgeController::class, 'show']);
            Route::put($slug . '/{id}', [F26EmailEdgeController::class, 'update']);
            Route::delete($slug . '/{id}', [F26EmailEdgeController::class, 'destroy']);
        }
    });
