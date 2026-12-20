<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch12\Controllers\F57DoubleEntrySubledgerController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F57 (Double-Entry Sub-Ledger & GL Journal Sync) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['double-entry-subledger', 'double-entry-sub-ledger-gl-journal-sync'] as $slug) {
            Route::post($slug, [F57DoubleEntrySubledgerController::class, 'execute']);
            Route::get($slug, [F57DoubleEntrySubledgerController::class, 'index']);
            Route::get($slug . '/{id}', [F57DoubleEntrySubledgerController::class, 'show']);
            Route::put($slug . '/{id}', [F57DoubleEntrySubledgerController::class, 'update']);
            Route::delete($slug . '/{id}', [F57DoubleEntrySubledgerController::class, 'destroy']);
        }
    });
