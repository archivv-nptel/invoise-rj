<?php

declare(strict_types=1);

use App\Http\Controllers\RecurringDunningController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/recurring-subscription-usage-dunning')
    ->name('r20_f03.recurring_dunning.')
    ->group(static function (): void {
        Route::get('/healthz', [RecurringDunningController::class, 'healthz'])->name('healthz');
        Route::post('/', [RecurringDunningController::class, 'execute'])->name('execute');
        Route::get('/{executionId}', [RecurringDunningController::class, 'show'])->name('show');
        Route::post('/{executionId}/transition', [RecurringDunningController::class, 'transition'])->name('transition');
        Route::get('/{executionId}/stream', [RecurringDunningController::class, 'stream'])->name('stream');
    });
