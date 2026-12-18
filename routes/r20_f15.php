<?php

declare(strict_types=1);

use App\Http\Controllers\AutomatedCiSuiteController;
use Illuminate\Support\Facades\Route;

Route::prefix('/api/v2/invoise_rj/automated-contract-load-regression-ci-suite')
    ->middleware('api')
    ->group(function (): void {
        Route::get('/healthz', [AutomatedCiSuiteController::class, 'healthz'])
            ->name('r20.f15.healthz');

        Route::post('/run', [AutomatedCiSuiteController::class, 'run'])
            ->name('r20.f15.run');

        Route::get('/{id}', [AutomatedCiSuiteController::class, 'show'])
            ->where('id', '[A-Za-z0-9._:-]+')
            ->name('r20.f15.show');
    });
