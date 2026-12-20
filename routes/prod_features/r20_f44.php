<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch9\Controllers\F44Asc606RevRecController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F44 (Automated ASC 606 / IFRS 15 Revenue Recognition Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['asc606-revrec', 'automated-asc-606-ifrs-15-revrec-engine'] as $slug) {
            Route::post($slug, [F44Asc606RevRecController::class, 'execute']);
            Route::get($slug, [F44Asc606RevRecController::class, 'index']);
            Route::get($slug . '/{id}', [F44Asc606RevRecController::class, 'show']);
            Route::put($slug . '/{id}', [F44Asc606RevRecController::class, 'update']);
            Route::delete($slug . '/{id}', [F44Asc606RevRecController::class, 'destroy']);
        }
    });
