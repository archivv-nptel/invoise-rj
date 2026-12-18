<?php

declare(strict_types=1);

use App\Http\Controllers\FrozenSdkGatewayController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks')
    ->group(function (): void {
        Route::get('/healthz', [FrozenSdkGatewayController::class, 'healthz'])
            ->name('r20.f16.healthz');

        Route::post('/grants', [FrozenSdkGatewayController::class, 'issueGrant'])
            ->name('r20.f16.grants.issue');

        Route::get('/{id}', [FrozenSdkGatewayController::class, 'show'])
            ->where('id', '[a-zA-Z0-9._-]+')
            ->name('r20.f16.grants.show');
    });
