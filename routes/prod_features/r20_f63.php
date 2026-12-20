<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch13\Controllers\F63InvoiceFinancingController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F63 (Embedded Invoice-Financing API Bridge) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['invoice-financing', 'embedded-invoice-financing-api-bridge'] as $slug) {
            Route::post($slug, [F63InvoiceFinancingController::class, 'execute']);
            Route::get($slug, [F63InvoiceFinancingController::class, 'index']);
            Route::get($slug . '/{id}', [F63InvoiceFinancingController::class, 'show']);
            Route::put($slug . '/{id}', [F63InvoiceFinancingController::class, 'update']);
            Route::delete($slug . '/{id}', [F63InvoiceFinancingController::class, 'destroy']);
        }
    });
