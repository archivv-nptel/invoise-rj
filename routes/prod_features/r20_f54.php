<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch11\Controllers\F54ClientPoDisputePortalController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F54 (Enterprise Client PO & Dispute Portal) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['client-po-dispute-portal', 'enterprise-client-po-dispute-portal'] as $slug) {
            Route::post($slug, [F54ClientPoDisputePortalController::class, 'execute']);
            Route::get($slug, [F54ClientPoDisputePortalController::class, 'index']);
            Route::get($slug . '/{id}', [F54ClientPoDisputePortalController::class, 'show']);
            Route::put($slug . '/{id}', [F54ClientPoDisputePortalController::class, 'update']);
            Route::delete($slug . '/{id}', [F54ClientPoDisputePortalController::class, 'destroy']);
        }
    });
