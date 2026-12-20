<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch15\Controllers\F71HyperLocalPaymentController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F71 (Hyper-Local Payment-Method Auto-Selector) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['hyper-local-payment', 'hyper-local-payment-method-auto-selector'] as $slug) {
            Route::post($slug, [F71HyperLocalPaymentController::class, 'execute']);
            Route::get($slug, [F71HyperLocalPaymentController::class, 'index']);
            Route::get($slug . '/{id}', [F71HyperLocalPaymentController::class, 'show']);
            Route::put($slug . '/{id}', [F71HyperLocalPaymentController::class, 'update']);
            Route::delete($slug . '/{id}', [F71HyperLocalPaymentController::class, 'destroy']);
        }
    });
