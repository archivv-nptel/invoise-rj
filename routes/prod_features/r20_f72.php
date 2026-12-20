<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch15\Controllers\F72SoxOverrideAuditController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F72 (SOX/SOC1 Immutable Billing-Override Audit) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['sox-override-audit', 'sox-soc1-immutable-billing-override-audit'] as $slug) {
            Route::post($slug, [F72SoxOverrideAuditController::class, 'execute']);
            Route::get($slug, [F72SoxOverrideAuditController::class, 'index']);
            Route::get($slug . '/{id}', [F72SoxOverrideAuditController::class, 'show']);
            Route::put($slug . '/{id}', [F72SoxOverrideAuditController::class, 'update']);
            Route::delete($slug . '/{id}', [F72SoxOverrideAuditController::class, 'destroy']);
        }
    });
