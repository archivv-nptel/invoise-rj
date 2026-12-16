<?php

declare(strict_types=1);

use App\Http\Controllers\AutomatedBankFeedReconciliationController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/automated-bank-feed-reconciliation')->group(static function (): void {
    Route::get('/healthz', [AutomatedBankFeedReconciliationController::class, 'healthz']);
    Route::post('/execute', [AutomatedBankFeedReconciliationController::class, 'execute']);
    Route::post('/schedule', [AutomatedBankFeedReconciliationController::class, 'schedule']);
    Route::post('/dispatch', [AutomatedBankFeedReconciliationController::class, 'dispatchQueue']);
    Route::get('/{id}', [AutomatedBankFeedReconciliationController::class, 'show']);
    Route::get('/{id}/stream', [AutomatedBankFeedReconciliationController::class, 'stream']);
    Route::post('/{id}/transition', [AutomatedBankFeedReconciliationController::class, 'transition']);
});
