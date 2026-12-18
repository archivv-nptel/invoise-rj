<?php

declare(strict_types=1);

use App\Http\Controllers\R38UnifiedAiRouterController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/r38-unified-ai-router-dlp-guardrails')
    ->group(function (): void {
        Route::get('/healthz', [R38UnifiedAiRouterController::class, 'healthz'])
            ->name('r20.f10.healthz');
        Route::post('/route', [R38UnifiedAiRouterController::class, 'route'])
            ->name('r20.f10.route');
        Route::get('/{id}', [R38UnifiedAiRouterController::class, 'show'])
            ->name('r20.f10.show');
    });
