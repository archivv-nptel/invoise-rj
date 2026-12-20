<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch4\Controllers\F18E2eeVaultController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F18 (R08 Zero-Knowledge E2EE Sensitive Vault Mode) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['e2ee-vault', 'r08-zero-knowledge-e2ee-sensitive-vault-mode'] as $slug) {
            Route::post($slug, [F18E2eeVaultController::class, 'execute']);
            Route::get($slug, [F18E2eeVaultController::class, 'index']);
            Route::get($slug . '/{id}', [F18E2eeVaultController::class, 'show']);
            Route::put($slug . '/{id}', [F18E2eeVaultController::class, 'update']);
            Route::delete($slug . '/{id}', [F18E2eeVaultController::class, 'destroy']);
        }
    });
