<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch14\Controllers\F66CashflowForecastController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F66 (AI Cash-Flow Forecast & Late-Payer Scorer) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['cashflow-forecast', 'ai-cash-flow-forecast-late-payer-scorer'] as $slug) {
            Route::post($slug, [F66CashflowForecastController::class, 'execute']);
            Route::get($slug, [F66CashflowForecastController::class, 'index']);
            Route::get($slug . '/{id}', [F66CashflowForecastController::class, 'show']);
            Route::put($slug . '/{id}', [F66CashflowForecastController::class, 'update']);
            Route::delete($slug . '/{id}', [F66CashflowForecastController::class, 'destroy']);
        }
    });
