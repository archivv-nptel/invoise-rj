<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch5\Controllers\F24PdfExportController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F24 (R01 Deterministic PDF & Branded Report Export) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['pdf-export', 'r01-deterministic-pdf-branded-report-export'] as $slug) {
            Route::post($slug, [F24PdfExportController::class, 'execute']);
            Route::get($slug, [F24PdfExportController::class, 'index']);
            Route::get($slug . '/{id}', [F24PdfExportController::class, 'show']);
            Route::put($slug . '/{id}', [F24PdfExportController::class, 'update']);
            Route::delete($slug . '/{id}', [F24PdfExportController::class, 'destroy']);
        }
    });
