<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch6\Controllers\F28LightRagGraphController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F28 (R42 LightRAG Multi-Hop Context Enrichment) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['lightrag-graph', 'r42-lightrag-multi-hop-context-enrichment'] as $slug) {
            Route::post($slug, [F28LightRagGraphController::class, 'execute']);
            Route::get($slug, [F28LightRagGraphController::class, 'index']);
            Route::get($slug . '/{id}', [F28LightRagGraphController::class, 'show']);
            Route::put($slug . '/{id}', [F28LightRagGraphController::class, 'update']);
            Route::delete($slug . '/{id}', [F28LightRagGraphController::class, 'destroy']);
        }
    });
