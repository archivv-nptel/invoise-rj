<?php

declare(strict_types=1);

use App\Http\Controllers\QuoteToR33SignatureToInvoiceController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/quote-to-r33-signature-to-invoice')->group(function (): void {
    Route::get('/healthz', [QuoteToR33SignatureToInvoiceController::class, 'healthz']);
    Route::post('/execute', [QuoteToR33SignatureToInvoiceController::class, 'execute']);
    Route::post('/query', [QuoteToR33SignatureToInvoiceController::class, 'query']);
    Route::get('/{id}', [QuoteToR33SignatureToInvoiceController::class, 'show']);
    Route::get('/{id}/stream', [QuoteToR33SignatureToInvoiceController::class, 'stream']);
    Route::post('/{id}/transition', [QuoteToR33SignatureToInvoiceController::class, 'transition']);
});
