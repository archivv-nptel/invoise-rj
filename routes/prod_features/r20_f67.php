<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch14\Controllers\F67RegionalResidencyController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F67 (Regional Residency & R08 PCI-Free Vault) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['regional-residency', 'regional-residency-r08-pci-free-vault'] as $slug) {
            Route::post($slug, [F67RegionalResidencyController::class, 'execute']);
            Route::get($slug, [F67RegionalResidencyController::class, 'index']);
            Route::get($slug . '/{id}', [F67RegionalResidencyController::class, 'show']);
            Route::put($slug . '/{id}', [F67RegionalResidencyController::class, 'update']);
            Route::delete($slug . '/{id}', [F67RegionalResidencyController::class, 'destroy']);
        }
    });
