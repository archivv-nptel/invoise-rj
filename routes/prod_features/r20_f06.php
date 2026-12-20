<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch2\Controllers\F06QuoteSignatureController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F06 (Quote-to-R33-Signature-to-Invoice) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['quote-signature', 'quote-to-r33-signature-to-invoice'] as $slug) {
            Route::post($slug, [F06QuoteSignatureController::class, 'execute']);
            Route::get($slug, [F06QuoteSignatureController::class, 'index']);
            Route::get($slug . '/{id}', [F06QuoteSignatureController::class, 'show']);
            Route::put($slug . '/{id}', [F06QuoteSignatureController::class, 'update']);
            Route::delete($slug . '/{id}', [F06QuoteSignatureController::class, 'destroy']);
        }
    });
