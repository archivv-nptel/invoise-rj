<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch6\Controllers\F30NeuralOcrController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F30 (R34 Neural OCR & R43 Attachment Ingestion) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['neural-ocr', 'r34-neural-ocr-r43-attachment-ingestion'] as $slug) {
            Route::post($slug, [F30NeuralOcrController::class, 'execute']);
            Route::get($slug, [F30NeuralOcrController::class, 'index']);
            Route::get($slug . '/{id}', [F30NeuralOcrController::class, 'show']);
            Route::put($slug . '/{id}', [F30NeuralOcrController::class, 'update']);
            Route::delete($slug . '/{id}', [F30NeuralOcrController::class, 'destroy']);
        }
    });
