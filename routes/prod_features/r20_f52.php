<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch11\Controllers\F52MultiPspOrchestratorController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F52 (Zero-Take-Rate Multi-PSP Orchestrator) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['multi-psp-orchestrator', 'zero-take-rate-multi-psp-orchestrator'] as $slug) {
            Route::post($slug, [F52MultiPspOrchestratorController::class, 'execute']);
            Route::get($slug, [F52MultiPspOrchestratorController::class, 'index']);
            Route::get($slug . '/{id}', [F52MultiPspOrchestratorController::class, 'show']);
            Route::put($slug . '/{id}', [F52MultiPspOrchestratorController::class, 'update']);
            Route::delete($slug . '/{id}', [F52MultiPspOrchestratorController::class, 'destroy']);
        }
    });
