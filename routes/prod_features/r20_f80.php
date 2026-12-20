<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch16\Controllers\F80NlAiExecutionController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F80 (Autonomous Natural-Language AI Execution) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['nl-ai-execution', 'autonomous-natural-language-ai-execution'] as $slug) {
            Route::post($slug, [F80NlAiExecutionController::class, 'execute']);
            Route::get($slug, [F80NlAiExecutionController::class, 'index']);
            Route::get($slug . '/{id}', [F80NlAiExecutionController::class, 'show']);
            Route::put($slug . '/{id}', [F80NlAiExecutionController::class, 'update']);
            Route::delete($slug . '/{id}', [F80NlAiExecutionController::class, 'destroy']);
        }
    });
