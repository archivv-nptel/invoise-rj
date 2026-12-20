<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch2\Controllers\F08AccountingSyncController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F08 (Accounting Sync (Xero/QuickBooks/Tally)) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['accounting-sync', 'accounting-sync-xero-quickbooks-tally'] as $slug) {
            Route::post($slug, [F08AccountingSyncController::class, 'execute']);
            Route::get($slug, [F08AccountingSyncController::class, 'index']);
            Route::get($slug . '/{id}', [F08AccountingSyncController::class, 'show']);
            Route::put($slug . '/{id}', [F08AccountingSyncController::class, 'update']);
            Route::delete($slug . '/{id}', [F08AccountingSyncController::class, 'destroy']);
        }
    });
