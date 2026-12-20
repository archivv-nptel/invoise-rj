<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch1\Controllers\F03RecurringDunningController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F03 (Recurring Subscription & Usage Dunning) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['dunning-sync', 'recurring-subscription-usage-dunning'] as $slug) {
            Route::post($slug, [F03RecurringDunningController::class, 'execute']);
            Route::get($slug, [F03RecurringDunningController::class, 'index']);
            Route::get($slug . '/{id}', [F03RecurringDunningController::class, 'show']);
            Route::put($slug . '/{id}', [F03RecurringDunningController::class, 'update']);
            Route::delete($slug . '/{id}', [F03RecurringDunningController::class, 'destroy']);
        }
    });
