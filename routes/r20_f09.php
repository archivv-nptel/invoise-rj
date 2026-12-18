<?php

declare(strict_types=1);

use App\Http\Controllers\R22AuthzedRebacController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/r22-authzed-rebac-tenant-isolation')->group(static function (): void {
    Route::get('/healthz', [R22AuthzedRebacController::class, 'healthz'])
        ->name('r20.f09.healthz');

    Route::post('/check', [R22AuthzedRebacController::class, 'check'])
        ->name('r20.f09.check');

    Route::post('/outbox/replay', [R22AuthzedRebacController::class, 'replayOutbox'])
        ->name('r20.f09.outbox.replay');

    Route::get('/{id}', [R22AuthzedRebacController::class, 'show'])
        ->where('id', '^(?!healthz$)[a-zA-Z0-9._-]+$')
        ->name('r20.f09.show');
});
