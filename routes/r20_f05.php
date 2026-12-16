<?php

declare(strict_types=1);

use App\Http\Controllers\ClientPaymentPortalController;
use Illuminate\Support\Facades\Route;

/** @var list<string> $middleware */
$middleware = config('client_payment_portal.middleware', ['api']);

Route::prefix('api/v2/invoise_rj/client-self-service-payment-portals')
    ->middleware($middleware)
    ->group(static function (): void {
        Route::get('/healthz', [ClientPaymentPortalController::class, 'healthz'])
            ->name('r20_f05.healthz');

        Route::post('/', [ClientPaymentPortalController::class, 'execute'])
            ->name('r20_f05.execute');

        Route::get('/{executionId}', [ClientPaymentPortalController::class, 'show'])
            ->name('r20_f05.show');

        Route::post('/{executionId}/transition', [ClientPaymentPortalController::class, 'transition'])
            ->name('r20_f05.transition');

        Route::get('/{executionId}/stream', [ClientPaymentPortalController::class, 'stream'])
            ->name('r20_f05.stream');
    });
