<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch13\Controllers\F64PlanMigrationController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F64 (Plan-Migration & Grandfathering Orchestrator) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['plan-migration', 'plan-migration-grandfathering-orchestrator'] as $slug) {
            Route::post($slug, [F64PlanMigrationController::class, 'execute']);
            Route::get($slug, [F64PlanMigrationController::class, 'index']);
            Route::get($slug . '/{id}', [F64PlanMigrationController::class, 'show']);
            Route::put($slug . '/{id}', [F64PlanMigrationController::class, 'update']);
            Route::delete($slug . '/{id}', [F64PlanMigrationController::class, 'destroy']);
        }
    });
