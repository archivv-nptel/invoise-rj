<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch8\Controllers\F37FederatedMarketplaceController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F37 (Cross-Org Federated Sharing & Data Marketplace) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['federated-marketplace', 'cross-org-federated-sharing-data-marketplace'] as $slug) {
            Route::post($slug, [F37FederatedMarketplaceController::class, 'execute']);
            Route::get($slug, [F37FederatedMarketplaceController::class, 'index']);
            Route::get($slug . '/{id}', [F37FederatedMarketplaceController::class, 'show']);
            Route::put($slug . '/{id}', [F37FederatedMarketplaceController::class, 'update']);
            Route::delete($slug . '/{id}', [F37FederatedMarketplaceController::class, 'destroy']);
        }
    });
