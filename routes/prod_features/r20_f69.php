<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch14\Controllers\F69ApPortalSubmissionController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F69 (Enterprise AP-Portal Submission (Ariba/Coupa)) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['ap-portal-submission', 'enterprise-ap-portal-submission-ariba-coupa'] as $slug) {
            Route::post($slug, [F69ApPortalSubmissionController::class, 'execute']);
            Route::get($slug, [F69ApPortalSubmissionController::class, 'index']);
            Route::get($slug . '/{id}', [F69ApPortalSubmissionController::class, 'show']);
            Route::put($slug . '/{id}', [F69ApPortalSubmissionController::class, 'update']);
            Route::delete($slug . '/{id}', [F69ApPortalSubmissionController::class, 'destroy']);
        }
    });
