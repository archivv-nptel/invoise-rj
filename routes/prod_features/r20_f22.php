<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch5\Controllers\F22CrdtCollabController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F22 (R11 CRDT Multiplayer Co-Editing & Presence) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['crdt-collab', 'r11-crdt-multiplayer-co-editing-presence'] as $slug) {
            Route::post($slug, [F22CrdtCollabController::class, 'execute']);
            Route::get($slug, [F22CrdtCollabController::class, 'index']);
            Route::get($slug . '/{id}', [F22CrdtCollabController::class, 'show']);
            Route::put($slug . '/{id}', [F22CrdtCollabController::class, 'update']);
            Route::delete($slug . '/{id}', [F22CrdtCollabController::class, 'destroy']);
        }
    });
