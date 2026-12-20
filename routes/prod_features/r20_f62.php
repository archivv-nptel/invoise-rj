<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch13\Controllers\F62MarketplaceSplitsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F62 (Marketplace Split-Payments & Payout Ledger) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['marketplace-splits', 'marketplace-split-payments-payout-ledger'] as $slug) {
            Route::post($slug, [F62MarketplaceSplitsController::class, 'execute']);
            Route::get($slug, [F62MarketplaceSplitsController::class, 'index']);
            Route::get($slug . '/{id}', [F62MarketplaceSplitsController::class, 'show']);
            Route::put($slug . '/{id}', [F62MarketplaceSplitsController::class, 'update']);
            Route::delete($slug . '/{id}', [F62MarketplaceSplitsController::class, 'destroy']);
        }
    });
