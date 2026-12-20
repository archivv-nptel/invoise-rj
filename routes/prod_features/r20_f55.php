<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch11\Controllers\F55GlobalTaxIdController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F55 (Global Tax-ID, VIES/GSTIN & Reverse-Charge) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['global-tax-id', 'global-tax-id-vies-gstin-reverse-charge'] as $slug) {
            Route::post($slug, [F55GlobalTaxIdController::class, 'execute']);
            Route::get($slug, [F55GlobalTaxIdController::class, 'index']);
            Route::get($slug . '/{id}', [F55GlobalTaxIdController::class, 'show']);
            Route::put($slug . '/{id}', [F55GlobalTaxIdController::class, 'update']);
            Route::delete($slug . '/{id}', [F55GlobalTaxIdController::class, 'destroy']);
        }
    });
