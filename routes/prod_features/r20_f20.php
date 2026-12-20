<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch4\Controllers\F20UsageBillingController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F20 (Stripe/Usage Metering & Self-Serve Billing) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['usage-billing', 'stripe-usage-metering-self-serve-billing'] as $slug) {
            Route::post($slug, [F20UsageBillingController::class, 'execute']);
            Route::get($slug, [F20UsageBillingController::class, 'index']);
            Route::get($slug . '/{id}', [F20UsageBillingController::class, 'show']);
            Route::put($slug . '/{id}', [F20UsageBillingController::class, 'update']);
            Route::delete($slug . '/{id}', [F20UsageBillingController::class, 'destroy']);
        }
    });
