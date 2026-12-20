<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch1\Controllers\F01SidecarBillingController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F01 (TS Billing & Metering Sidecar API) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['billing-sidecar', 'ts-billing-metering-sidecar-api'] as $slug) {
            Route::post($slug, [F01SidecarBillingController::class, 'execute']);
            Route::get($slug, [F01SidecarBillingController::class, 'index']);
            Route::get($slug . '/{id}', [F01SidecarBillingController::class, 'show']);
            Route::put($slug . '/{id}', [F01SidecarBillingController::class, 'update']);
            Route::delete($slug . '/{id}', [F01SidecarBillingController::class, 'destroy']);
        }
    });
