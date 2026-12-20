<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch4\Controllers\F19OnboardingImporterController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F19 (Zero-Friction Importer & Interactive Templates) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['onboarding-importer', 'zero-friction-importer-interactive-templates'] as $slug) {
            Route::post($slug, [F19OnboardingImporterController::class, 'execute']);
            Route::get($slug, [F19OnboardingImporterController::class, 'index']);
            Route::get($slug . '/{id}', [F19OnboardingImporterController::class, 'show']);
            Route::put($slug . '/{id}', [F19OnboardingImporterController::class, 'update']);
            Route::delete($slug . '/{id}', [F19OnboardingImporterController::class, 'destroy']);
        }
    });
