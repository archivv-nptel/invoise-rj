<?php

declare(strict_types=1);

use App\Http\Controllers\R26CrmSyncController;
use Illuminate\Support\Facades\Route;

$middleware = config('r26_crm_sync.middleware', ['api']);
if (!is_array($middleware)) {
    $middleware = ['api'];
}

Route::prefix('api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync')
    ->middleware($middleware)
    ->group(static function (): void {
        Route::get('/healthz', [R26CrmSyncController::class, 'healthz'])
            ->name('r20_f04.r26_crm_sync.healthz');

        Route::post('/webhook', [R26CrmSyncController::class, 'webhook'])
            ->name('r20_f04.r26_crm_sync.webhook');

        Route::post('/', [R26CrmSyncController::class, 'execute'])
            ->name('r20_f04.r26_crm_sync.execute');

        Route::get('/{executionId}', [R26CrmSyncController::class, 'show'])
            ->name('r20_f04.r26_crm_sync.show');

        Route::post('/{executionId}/transition', [R26CrmSyncController::class, 'transition'])
            ->name('r20_f04.r26_crm_sync.transition');

        Route::get('/{executionId}/stream', [R26CrmSyncController::class, 'stream'])
            ->name('r20_f04.r26_crm_sync.stream');
    });
