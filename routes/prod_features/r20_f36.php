<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch8\Controllers\F36MultiRegionGeoController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F36 (Active-Active Multi-Region Geo-Replication) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['multi-region-geo', 'active-active-multi-region-geo-replication'] as $slug) {
            Route::post($slug, [F36MultiRegionGeoController::class, 'execute']);
            Route::get($slug, [F36MultiRegionGeoController::class, 'index']);
            Route::get($slug . '/{id}', [F36MultiRegionGeoController::class, 'show']);
            Route::put($slug . '/{id}', [F36MultiRegionGeoController::class, 'update']);
            Route::delete($slug . '/{id}', [F36MultiRegionGeoController::class, 'destroy']);
        }
    });
