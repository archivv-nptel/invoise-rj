<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch9\Controllers\F45SovereignEinvoicingController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F45 (Sovereign E-Invoicing Clearance Hub (UBL, ZATCA, GSTN)) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['einvoicing-clearance', 'sovereign-e-invoicing-clearance-hub'] as $slug) {
            Route::post($slug, [F45SovereignEinvoicingController::class, 'execute']);
            Route::get($slug, [F45SovereignEinvoicingController::class, 'index']);
            Route::get($slug . '/{id}', [F45SovereignEinvoicingController::class, 'show']);
            Route::put($slug . '/{id}', [F45SovereignEinvoicingController::class, 'update']);
            Route::delete($slug . '/{id}', [F45SovereignEinvoicingController::class, 'destroy']);
        }
    });
