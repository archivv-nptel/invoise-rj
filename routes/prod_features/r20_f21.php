<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch5\Controllers\F21EdgeCacheController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F21 (Edge Caching, Streaming & Latency Optimization) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['edge-cache', 'edge-caching-streaming-latency-optimization'] as $slug) {
            Route::post($slug, [F21EdgeCacheController::class, 'execute']);
            Route::get($slug, [F21EdgeCacheController::class, 'index']);
            Route::get($slug . '/{id}', [F21EdgeCacheController::class, 'show']);
            Route::put($slug . '/{id}', [F21EdgeCacheController::class, 'update']);
            Route::delete($slug . '/{id}', [F21EdgeCacheController::class, 'destroy']);
        }
    });
