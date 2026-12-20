<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch4\Controllers\F17StoragePartitionController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F17 (Postgres/Object-Store Partitioning & Backup) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['storage-partitions', 'postgres-object-store-partitioning-backup'] as $slug) {
            Route::post($slug, [F17StoragePartitionController::class, 'execute']);
            Route::get($slug, [F17StoragePartitionController::class, 'index']);
            Route::get($slug . '/{id}', [F17StoragePartitionController::class, 'show']);
            Route::put($slug . '/{id}', [F17StoragePartitionController::class, 'update']);
            Route::delete($slug . '/{id}', [F17StoragePartitionController::class, 'destroy']);
        }
    });
