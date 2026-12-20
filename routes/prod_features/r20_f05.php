<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch1\Controllers\F05ClientPaymentPortalController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F05 (Client Self-Service Payment Portals) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['payment-portals', 'client-self-service-payment-portals'] as $slug) {
            Route::post($slug, [F05ClientPaymentPortalController::class, 'execute']);
            Route::get($slug, [F05ClientPaymentPortalController::class, 'index']);
            Route::get($slug . '/{id}', [F05ClientPaymentPortalController::class, 'show']);
            Route::put($slug . '/{id}', [F05ClientPaymentPortalController::class, 'update']);
            Route::delete($slug . '/{id}', [F05ClientPaymentPortalController::class, 'destroy']);
        }
    });
