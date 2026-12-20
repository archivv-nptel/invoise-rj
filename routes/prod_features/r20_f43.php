<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch9\Controllers\F43RampedContractsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F43 (Multi-Year Ramped B2B Contracts & Co-Term Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['ramped-contracts', 'multi-year-ramped-b2b-contracts-co-term'] as $slug) {
            Route::post($slug, [F43RampedContractsController::class, 'execute']);
            Route::get($slug, [F43RampedContractsController::class, 'index']);
            Route::get($slug . '/{id}', [F43RampedContractsController::class, 'show']);
            Route::put($slug . '/{id}', [F43RampedContractsController::class, 'update']);
            Route::delete($slug . '/{id}', [F43RampedContractsController::class, 'destroy']);
        }
    });
