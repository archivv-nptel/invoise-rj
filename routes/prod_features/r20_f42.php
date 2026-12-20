<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch9\Controllers\F42PrepaidWalletController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F42 (Prepaid Credit Wallet & Auto-Top-Up Ledger) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['prepaid-wallet', 'prepaid-credit-wallet-auto-top-up-ledger'] as $slug) {
            Route::post($slug, [F42PrepaidWalletController::class, 'execute']);
            Route::get($slug, [F42PrepaidWalletController::class, 'index']);
            Route::get($slug . '/{id}', [F42PrepaidWalletController::class, 'show']);
            Route::put($slug . '/{id}', [F42PrepaidWalletController::class, 'update']);
            Route::delete($slug . '/{id}', [F42PrepaidWalletController::class, 'destroy']);
        }
    });
