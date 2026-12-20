<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch1\Controllers\F04CrmDealSyncController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F04 (R26 CRM Deal-to-Invoice Auto-Sync) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['crm-sync', 'r26-crm-deal-to-invoice-auto-sync'] as $slug) {
            Route::post($slug, [F04CrmDealSyncController::class, 'execute']);
            Route::get($slug, [F04CrmDealSyncController::class, 'index']);
            Route::get($slug . '/{id}', [F04CrmDealSyncController::class, 'show']);
            Route::put($slug . '/{id}', [F04CrmDealSyncController::class, 'update']);
            Route::delete($slug . '/{id}', [F04CrmDealSyncController::class, 'destroy']);
        }
    });
