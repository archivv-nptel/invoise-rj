<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch16\Controllers\F76EntitlementsBusController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F76 (Real-Time Billing-to-R22 Entitlements Bus) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['entitlements-bus', 'real-time-billing-to-r22-entitlements-bus'] as $slug) {
            Route::post($slug, [F76EntitlementsBusController::class, 'execute']);
            Route::get($slug, [F76EntitlementsBusController::class, 'index']);
            Route::get($slug . '/{id}', [F76EntitlementsBusController::class, 'show']);
            Route::put($slug . '/{id}', [F76EntitlementsBusController::class, 'update']);
            Route::delete($slug . '/{id}', [F76EntitlementsBusController::class, 'destroy']);
        }
    });
