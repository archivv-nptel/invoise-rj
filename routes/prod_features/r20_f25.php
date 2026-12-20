<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch5\Controllers\F25FeatureFlagsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F25 (R16 Feature Flags & Controlled Rollout SDK) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['feature-flags', 'r16-feature-flags-controlled-rollout-sdk'] as $slug) {
            Route::post($slug, [F25FeatureFlagsController::class, 'execute']);
            Route::get($slug, [F25FeatureFlagsController::class, 'index']);
            Route::get($slug . '/{id}', [F25FeatureFlagsController::class, 'show']);
            Route::put($slug . '/{id}', [F25FeatureFlagsController::class, 'update']);
            Route::delete($slug . '/{id}', [F25FeatureFlagsController::class, 'destroy']);
        }
    });
