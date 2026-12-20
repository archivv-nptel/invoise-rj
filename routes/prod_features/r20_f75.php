<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch15\Controllers\F75IdempotentIngestController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F75 (500M+ Events/Mo Idempotent Ingest API) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['idempotent-ingest', '500m-events-mo-idempotent-ingest-api'] as $slug) {
            Route::post($slug, [F75IdempotentIngestController::class, 'execute']);
            Route::get($slug, [F75IdempotentIngestController::class, 'index']);
            Route::get($slug . '/{id}', [F75IdempotentIngestController::class, 'show']);
            Route::put($slug . '/{id}', [F75IdempotentIngestController::class, 'update']);
            Route::delete($slug . '/{id}', [F75IdempotentIngestController::class, 'destroy']);
        }
    });
