<?php

declare(strict_types=1);

use App\Http\Controllers\R03CloudEventsBridgeController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/r03-cloudevents-durable-workflow-bridge')
    ->group(function (): void {
        Route::get('/healthz', [R03CloudEventsBridgeController::class, 'healthz'])
            ->name('r20.f13.healthz');

        Route::post('/events', [R03CloudEventsBridgeController::class, 'enqueue'])
            ->name('r20.f13.events.enqueue');

        Route::post('/outbox/poll', [R03CloudEventsBridgeController::class, 'poll'])
            ->name('r20.f13.outbox.poll');

        Route::get('/{id}', [R03CloudEventsBridgeController::class, 'show'])
            ->where('id', '[a-zA-Z0-9._-]+')
            ->name('r20.f13.events.show');
    });
