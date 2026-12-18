<?php

declare(strict_types=1);

use App\Http\Controllers\TypedMcpServerController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/typed-mcp-server-tool-schema-contract')
    ->group(static function (): void {
        Route::get('/healthz', [TypedMcpServerController::class, 'healthz'])
            ->name('r20.f12.healthz');
        Route::post('/invoke', [TypedMcpServerController::class, 'invoke'])
            ->name('r20.f12.invoke');
        Route::post('/{id}/approve', [TypedMcpServerController::class, 'approve'])
            ->name('r20.f12.approve');
        Route::get('/{id}', [TypedMcpServerController::class, 'show'])
            ->name('r20.f12.show');
    });
