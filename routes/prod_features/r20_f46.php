<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch10\Controllers\F46MultiEntityBillingController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F46 (Multi-Entity Consolidated Billing Tree & Eliminations) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['multi-entity-billing', 'multi-entity-consolidated-billing-tree'] as $slug) {
            Route::post($slug, [F46MultiEntityBillingController::class, 'execute']);
            Route::get($slug, [F46MultiEntityBillingController::class, 'index']);
            Route::get($slug . '/{id}', [F46MultiEntityBillingController::class, 'show']);
            Route::put($slug . '/{id}', [F46MultiEntityBillingController::class, 'update']);
            Route::delete($slug . '/{id}', [F46MultiEntityBillingController::class, 'destroy']);
        }
    });
