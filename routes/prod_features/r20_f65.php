<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch13\Controllers\F65ChargebackEvidenceController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F65 (Automated Chargeback Evidence Assembler) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['chargeback-evidence', 'automated-chargeback-evidence-assembler'] as $slug) {
            Route::post($slug, [F65ChargebackEvidenceController::class, 'execute']);
            Route::get($slug, [F65ChargebackEvidenceController::class, 'index']);
            Route::get($slug . '/{id}', [F65ChargebackEvidenceController::class, 'show']);
            Route::put($slug . '/{id}', [F65ChargebackEvidenceController::class, 'update']);
            Route::delete($slug . '/{id}', [F65ChargebackEvidenceController::class, 'destroy']);
        }
    });
