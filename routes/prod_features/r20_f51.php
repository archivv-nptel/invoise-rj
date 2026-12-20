<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch11\Controllers\F51PredictiveDunningController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F51 (AI Predictive Dunning & Recovery Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['predictive-dunning', 'ai-predictive-dunning-recovery-engine'] as $slug) {
            Route::post($slug, [F51PredictiveDunningController::class, 'execute']);
            Route::get($slug, [F51PredictiveDunningController::class, 'index']);
            Route::get($slug . '/{id}', [F51PredictiveDunningController::class, 'show']);
            Route::put($slug . '/{id}', [F51PredictiveDunningController::class, 'update']);
            Route::delete($slug . '/{id}', [F51PredictiveDunningController::class, 'destroy']);
        }
    });
