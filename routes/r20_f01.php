<?php

declare(strict_types=1);

use App\Http\Controllers\TsBillingMeteringSidecarController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/ts-billing-metering-sidecar-api')->group(static function (): void {
    Route::get('/healthz', [TsBillingMeteringSidecarController::class, 'healthz'])
        ->name('r20.f01.healthz');

    Route::post('/', [TsBillingMeteringSidecarController::class, 'execute'])
        ->name('r20.f01.execute');

    Route::get('/{executionId}', [TsBillingMeteringSidecarController::class, 'show'])
        ->name('r20.f01.show');

    Route::post('/{executionId}/transitions', [TsBillingMeteringSidecarController::class, 'transition'])
        ->name('r20.f01.transition');

    Route::get('/{executionId}/stream', [TsBillingMeteringSidecarController::class, 'stream'])
        ->name('r20.f01.stream');
});
