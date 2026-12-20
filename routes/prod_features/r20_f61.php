<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch13\Controllers\F61FxLockRevalController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F61 (Multi-Currency FX Lock & Gain/Loss Reval) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['fx-lock-reval', 'multi-currency-fx-lock-gain-loss-reval'] as $slug) {
            Route::post($slug, [F61FxLockRevalController::class, 'execute']);
            Route::get($slug, [F61FxLockRevalController::class, 'index']);
            Route::get($slug . '/{id}', [F61FxLockRevalController::class, 'show']);
            Route::put($slug . '/{id}', [F61FxLockRevalController::class, 'update']);
            Route::delete($slug . '/{id}', [F61FxLockRevalController::class, 'destroy']);
        }
    });
