<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch7\Controllers\F33I18nComplianceController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F33 (Full i18n, RTL & Regional Compliance Pack) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['i18n-compliance', 'full-i18n-rtl-regional-compliance-pack'] as $slug) {
            Route::post($slug, [F33I18nComplianceController::class, 'execute']);
            Route::get($slug, [F33I18nComplianceController::class, 'index']);
            Route::get($slug . '/{id}', [F33I18nComplianceController::class, 'show']);
            Route::put($slug . '/{id}', [F33I18nComplianceController::class, 'update']);
            Route::delete($slug . '/{id}', [F33I18nComplianceController::class, 'destroy']);
        }
    });
