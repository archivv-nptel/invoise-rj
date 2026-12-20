<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch12\Controllers\F59ChurnSaveFlowController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F59 (Churn-Save Pause & Downgrade Flow Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['churn-save-flow', 'churn-save-pause-downgrade-flow-engine'] as $slug) {
            Route::post($slug, [F59ChurnSaveFlowController::class, 'execute']);
            Route::get($slug, [F59ChurnSaveFlowController::class, 'index']);
            Route::get($slug . '/{id}', [F59ChurnSaveFlowController::class, 'show']);
            Route::put($slug . '/{id}', [F59ChurnSaveFlowController::class, 'update']);
            Route::delete($slug . '/{id}', [F59ChurnSaveFlowController::class, 'destroy']);
        }
    });
