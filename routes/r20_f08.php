<?php

declare(strict_types=1);

use App\Http\Controllers\AccountingSyncController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally')
    ->middleware(['api'])
    ->group(static function (): void {
        Route::get('/healthz', [AccountingSyncController::class, 'healthz'])
            ->name('r20.f08.accounting_sync.healthz');

        Route::post('/execute', [AccountingSyncController::class, 'execute'])
            ->name('r20.f08.accounting_sync.execute');

        Route::get('/{id}', [AccountingSyncController::class, 'show'])
            ->name('r20.f08.accounting_sync.show');

        Route::get('/{id}/stream', [AccountingSyncController::class, 'stream'])
            ->name('r20.f08.accounting_sync.stream');

        Route::post('/{id}/transition', [AccountingSyncController::class, 'transition'])
            ->name('r20.f08.accounting_sync.transition');
    });
