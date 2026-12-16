<?php

declare(strict_types=1);

use App\Http\Controllers\MultiCurrencyTaxController;
use Illuminate\Support\Facades\Route;

Route::post('/', [MultiCurrencyTaxController::class, 'execute'])
    ->name('r20_f02.multi_currency_tax.execute');

Route::get('/healthz', [MultiCurrencyTaxController::class, 'healthz'])
    ->name('r20_f02.multi_currency_tax.healthz');

Route::get('/{executionId}', [MultiCurrencyTaxController::class, 'show'])
    ->name('r20_f02.multi_currency_tax.show');

Route::post('/{executionId}/transition', [MultiCurrencyTaxController::class, 'transition'])
    ->name('r20_f02.multi_currency_tax.transition');

Route::get('/{executionId}/stream', [MultiCurrencyTaxController::class, 'stream'])
    ->name('r20_f02.multi_currency_tax.stream');
