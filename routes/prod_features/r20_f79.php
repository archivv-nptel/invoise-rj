<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch16\Controllers\F79OpenWeightAiModelsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F79 (Open-Weight AI Model Research (Receipt/Invoice OCR, Cashflow Forecasting & Collections)) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['open-weight-ai-models', 'open-weight-ai-model-research'] as $slug) {
            Route::post($slug, [F79OpenWeightAiModelsController::class, 'execute']);
            Route::get($slug, [F79OpenWeightAiModelsController::class, 'index']);
            Route::get($slug . '/{id}', [F79OpenWeightAiModelsController::class, 'show']);
            Route::put($slug . '/{id}', [F79OpenWeightAiModelsController::class, 'update']);
            Route::delete($slug . '/{id}', [F79OpenWeightAiModelsController::class, 'destroy']);
        }
    });
