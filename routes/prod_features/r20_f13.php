<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch3\Controllers\F13WorkflowBridgeController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F13 (R03 CloudEvents & Durable Workflow Bridge) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['workflow-bridge', 'r03-cloudevents-durable-workflow-bridge'] as $slug) {
            Route::post($slug, [F13WorkflowBridgeController::class, 'execute']);
            Route::get($slug, [F13WorkflowBridgeController::class, 'index']);
            Route::get($slug . '/{id}', [F13WorkflowBridgeController::class, 'show']);
            Route::put($slug . '/{id}', [F13WorkflowBridgeController::class, 'update']);
            Route::delete($slug . '/{id}', [F13WorkflowBridgeController::class, 'destroy']);
        }
    });
