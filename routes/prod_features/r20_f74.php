<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch15\Controllers\F74CreditLimitRiskController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F74 (Credit-Limit & Net-30/60 Risk Enforcement) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['credit-limit-risk', 'credit-limit-net-30-60-risk-enforcement'] as $slug) {
            Route::post($slug, [F74CreditLimitRiskController::class, 'execute']);
            Route::get($slug, [F74CreditLimitRiskController::class, 'index']);
            Route::get($slug . '/{id}', [F74CreditLimitRiskController::class, 'show']);
            Route::put($slug . '/{id}', [F74CreditLimitRiskController::class, 'update']);
            Route::delete($slug . '/{id}', [F74CreditLimitRiskController::class, 'destroy']);
        }
    });
