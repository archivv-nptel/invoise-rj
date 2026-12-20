<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch3\Controllers\F15CiQualitySuiteController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F15 (Automated Contract, Load & Regression CI Suite) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['ci-quality-suite', 'automated-contract-load-regression-ci-suite'] as $slug) {
            Route::post($slug, [F15CiQualitySuiteController::class, 'execute']);
            Route::get($slug, [F15CiQualitySuiteController::class, 'index']);
            Route::get($slug . '/{id}', [F15CiQualitySuiteController::class, 'show']);
            Route::put($slug . '/{id}', [F15CiQualitySuiteController::class, 'update']);
            Route::delete($slug . '/{id}', [F15CiQualitySuiteController::class, 'destroy']);
        }
    });
