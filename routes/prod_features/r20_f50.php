<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch10\Controllers\F50PaymentRailRouterController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F50 (Smart Payment-Rail Router (Card->ACH/UPI)) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['payment-rail-router', 'smart-payment-rail-router-card-ach-upi'] as $slug) {
            Route::post($slug, [F50PaymentRailRouterController::class, 'execute']);
            Route::get($slug, [F50PaymentRailRouterController::class, 'index']);
            Route::get($slug . '/{id}', [F50PaymentRailRouterController::class, 'show']);
            Route::put($slug . '/{id}', [F50PaymentRailRouterController::class, 'update']);
            Route::delete($slug . '/{id}', [F50PaymentRailRouterController::class, 'destroy']);
        }
    });
