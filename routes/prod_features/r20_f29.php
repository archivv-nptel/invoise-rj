<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch6\Controllers\F29VoiceTtsController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F29 (R02 Multilingual TTS & R10 Voice Command Mode) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['voice-tts', 'r02-multilingual-tts-r10-voice-command-mode'] as $slug) {
            Route::post($slug, [F29VoiceTtsController::class, 'execute']);
            Route::get($slug, [F29VoiceTtsController::class, 'index']);
            Route::get($slug . '/{id}', [F29VoiceTtsController::class, 'show']);
            Route::put($slug . '/{id}', [F29VoiceTtsController::class, 'update']);
            Route::delete($slug . '/{id}', [F29VoiceTtsController::class, 'destroy']);
        }
    });
