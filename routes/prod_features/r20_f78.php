<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch16\Controllers\F78MarginLeakageAuditorController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F78 (Autonomous Margin-Leakage & Unbilled Auditor) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['margin-leakage-auditor', 'autonomous-margin-leakage-unbilled-auditor'] as $slug) {
            Route::post($slug, [F78MarginLeakageAuditorController::class, 'execute']);
            Route::get($slug, [F78MarginLeakageAuditorController::class, 'index']);
            Route::get($slug . '/{id}', [F78MarginLeakageAuditorController::class, 'show']);
            Route::put($slug . '/{id}', [F78MarginLeakageAuditorController::class, 'update']);
            Route::delete($slug . '/{id}', [F78MarginLeakageAuditorController::class, 'destroy']);
        }
    });
