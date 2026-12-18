<?php

declare(strict_types=1);

use App\Http\Controllers\R24HybridSearchController;
use Illuminate\Support\Facades\Route;

Route::prefix('/api/v2/invoise_rj/r24-hybrid-lexical-vector-search-adapter')
    ->middleware('api')
    ->group(function (): void {
        Route::get('/healthz', [R24HybridSearchController::class, 'healthz'])
            ->name('r20.f14.healthz');

        Route::post('/query', [R24HybridSearchController::class, 'query'])
            ->name('r20.f14.query');

        Route::get('/{id}', [R24HybridSearchController::class, 'show'])
            ->where('id', '[A-Za-z0-9._:-]+')
            ->name('r20.f14.show');
    });
