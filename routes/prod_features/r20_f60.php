<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch12\Controllers\F60RealtimeArrNrrController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F60 (Real-Time SaaS ARR/NRR/Deferred-Rev Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['realtime-arr-nrr', 'real-time-saas-arr-nrr-deferred-rev-engine'] as $slug) {
            Route::post($slug, [F60RealtimeArrNrrController::class, 'execute']);
            Route::get($slug, [F60RealtimeArrNrrController::class, 'index']);
            Route::get($slug . '/{id}', [F60RealtimeArrNrrController::class, 'show']);
            Route::put($slug . '/{id}', [F60RealtimeArrNrrController::class, 'update']);
            Route::delete($slug . '/{id}', [F60RealtimeArrNrrController::class, 'destroy']);
        }
    });
