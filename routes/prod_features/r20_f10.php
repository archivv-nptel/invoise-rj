<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch2\Controllers\F10AiRouterDlpController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F10 (R38 Unified AI Router & DLP Guardrails) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['ai-router-dlp', 'r38-unified-ai-router-dlp-guardrails'] as $slug) {
            Route::post($slug, [F10AiRouterDlpController::class, 'execute']);
            Route::get($slug, [F10AiRouterDlpController::class, 'index']);
            Route::get($slug . '/{id}', [F10AiRouterDlpController::class, 'show']);
            Route::put($slug . '/{id}', [F10AiRouterDlpController::class, 'update']);
            Route::delete($slug . '/{id}', [F10AiRouterDlpController::class, 'destroy']);
        }
    });
