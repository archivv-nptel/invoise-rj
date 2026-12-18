<?php

declare(strict_types=1);

use App\Http\Controllers\R07TelemetryHookController;
use Illuminate\Support\Facades\Route;

Route::prefix('/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook')
    ->middleware('api')
    ->group(function (): void {
        Route::get('/healthz', [R07TelemetryHookController::class, 'healthz'])
            ->name('r20.f11.healthz');

        Route::post('/ingest', [R07TelemetryHookController::class, 'ingest'])
            ->name('r20.f11.ingest');

        Route::get('/{id}', [R07TelemetryHookController::class, 'show'])
            ->where('id', '[A-Za-z0-9._:-]+')
            ->name('r20.f11.show');
    });
