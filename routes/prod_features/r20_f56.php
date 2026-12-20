<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch12\Controllers\F56QuoteToCashController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F56 (Interactive Quote-to-Cash & R33 E-Sign Bridge) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['quote-to-cash', 'interactive-quote-to-cash-r33-esign-bridge'] as $slug) {
            Route::post($slug, [F56QuoteToCashController::class, 'execute']);
            Route::get($slug, [F56QuoteToCashController::class, 'index']);
            Route::get($slug . '/{id}', [F56QuoteToCashController::class, 'show']);
            Route::put($slug . '/{id}', [F56QuoteToCashController::class, 'update']);
            Route::delete($slug . '/{id}', [F56QuoteToCashController::class, 'destroy']);
        }
    });
