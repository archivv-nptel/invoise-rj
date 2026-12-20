<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch10\Controllers\F48SpendCapWebhooksController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F48 (Real-Time Spend-Cap & Anomaly Webhooks) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['spend-cap-webhooks', 'real-time-spend-cap-anomaly-webhooks'] as $slug) {
            Route::post($slug, [F48SpendCapWebhooksController::class, 'execute']);
            Route::get($slug, [F48SpendCapWebhooksController::class, 'index']);
            Route::get($slug . '/{id}', [F48SpendCapWebhooksController::class, 'show']);
            Route::put($slug . '/{id}', [F48SpendCapWebhooksController::class, 'update']);
            Route::delete($slug . '/{id}', [F48SpendCapWebhooksController::class, 'destroy']);
        }
    });
