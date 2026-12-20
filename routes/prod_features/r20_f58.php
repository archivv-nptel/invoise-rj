<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch12\Controllers\F58UsageBackfillDedupController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F58 (Late-Arriving Usage Backfill & Dedup Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['usage-backfill-dedup', 'late-arriving-usage-backfill-dedup-engine'] as $slug) {
            Route::post($slug, [F58UsageBackfillDedupController::class, 'execute']);
            Route::get($slug, [F58UsageBackfillDedupController::class, 'index']);
            Route::get($slug . '/{id}', [F58UsageBackfillDedupController::class, 'show']);
            Route::put($slug . '/{id}', [F58UsageBackfillDedupController::class, 'update']);
            Route::delete($slug . '/{id}', [F58UsageBackfillDedupController::class, 'destroy']);
        }
    });
