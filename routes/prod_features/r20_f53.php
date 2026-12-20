<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch11\Controllers\F53VirtualIbanReconcilerController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F53 (Virtual-IBAN & ACH Lockbox Auto-Reconciler) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['virtual-iban-reconciler', 'virtual-iban-ach-lockbox-auto-reconciler'] as $slug) {
            Route::post($slug, [F53VirtualIbanReconcilerController::class, 'execute']);
            Route::get($slug, [F53VirtualIbanReconcilerController::class, 'index']);
            Route::get($slug . '/{id}', [F53VirtualIbanReconcilerController::class, 'show']);
            Route::put($slug . '/{id}', [F53VirtualIbanReconcilerController::class, 'update']);
            Route::delete($slug . '/{id}', [F53VirtualIbanReconcilerController::class, 'destroy']);
        }
    });
