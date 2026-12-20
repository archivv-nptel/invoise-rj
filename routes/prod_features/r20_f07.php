<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch2\Controllers\F07BankReconciliationController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F07 (Automated Bank Feed Reconciliation) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['bank-reconciliation', 'automated-bank-feed-reconciliation'] as $slug) {
            Route::post($slug, [F07BankReconciliationController::class, 'execute']);
            Route::get($slug, [F07BankReconciliationController::class, 'index']);
            Route::get($slug . '/{id}', [F07BankReconciliationController::class, 'show']);
            Route::put($slug . '/{id}', [F07BankReconciliationController::class, 'update']);
            Route::delete($slug . '/{id}', [F07BankReconciliationController::class, 'destroy']);
        }
    });
