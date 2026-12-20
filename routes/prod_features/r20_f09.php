<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch2\Controllers\F09RebacIsolationController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F09 (R22 Authzed ReBAC & Tenant Isolation) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['rebac-isolation', 'r22-authzed-rebac-tenant-isolation'] as $slug) {
            Route::post($slug, [F09RebacIsolationController::class, 'execute']);
            Route::get($slug, [F09RebacIsolationController::class, 'index']);
            Route::get($slug . '/{id}', [F09RebacIsolationController::class, 'show']);
            Route::put($slug . '/{id}', [F09RebacIsolationController::class, 'update']);
            Route::delete($slug . '/{id}', [F09RebacIsolationController::class, 'destroy']);
        }
    });
