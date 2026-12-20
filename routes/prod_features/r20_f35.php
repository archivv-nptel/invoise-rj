<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch7\Controllers\F35AutonomousAgentController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F35 (Self-Optimizing Autonomous Domain Agent v2) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['autonomous-agent-v2', 'self-optimizing-autonomous-domain-agent-v2'] as $slug) {
            Route::post($slug, [F35AutonomousAgentController::class, 'execute']);
            Route::get($slug, [F35AutonomousAgentController::class, 'index']);
            Route::get($slug . '/{id}', [F35AutonomousAgentController::class, 'show']);
            Route::put($slug . '/{id}', [F35AutonomousAgentController::class, 'update']);
            Route::delete($slug . '/{id}', [F35AutonomousAgentController::class, 'destroy']);
        }
    });
