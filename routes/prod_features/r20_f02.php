<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch1\Controllers\F02MultiCurrencyTaxController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F02 (Multi-Currency & Automated Tax/GST) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['tax-fx', 'multi-currency-automated-tax-gst'] as $slug) {
            Route::post($slug, [F02MultiCurrencyTaxController::class, 'execute']);
            Route::get($slug, [F02MultiCurrencyTaxController::class, 'index']);
            Route::get($slug . '/{id}', [F02MultiCurrencyTaxController::class, 'show']);
            Route::put($slug . '/{id}', [F02MultiCurrencyTaxController::class, 'update']);
            Route::delete($slug . '/{id}', [F02MultiCurrencyTaxController::class, 'destroy']);
        }
    });
