<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch3\Controllers\F14HybridSearchController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F14 (R24 Hybrid Lexical-Vector Search Adapter) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['hybrid-search', 'r24-hybrid-lexical-vector-search-adapter'] as $slug) {
            Route::post($slug, [F14HybridSearchController::class, 'execute']);
            Route::get($slug, [F14HybridSearchController::class, 'index']);
            Route::get($slug . '/{id}', [F14HybridSearchController::class, 'show']);
            Route::put($slug . '/{id}', [F14HybridSearchController::class, 'update']);
            Route::delete($slug . '/{id}', [F14HybridSearchController::class, 'destroy']);
        }
    });
