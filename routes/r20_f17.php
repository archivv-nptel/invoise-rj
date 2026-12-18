<?php

declare(strict_types=1);

use App\Http\Controllers\StoragePartitionBackupController;
use Illuminate\Support\Facades\Route;

Route::prefix('api/v2/invoise_rj/postgres-object-store-partitioning-backup')
    ->group(function (): void {
        Route::get('/healthz', [StoragePartitionBackupController::class, 'healthz'])
            ->name('r20.f17.healthz');

        Route::post('/partitions', [StoragePartitionBackupController::class, 'plan'])
            ->name('r20.f17.partitions.plan');

        Route::get('/{id}', [StoragePartitionBackupController::class, 'show'])
            ->where('id', '[a-zA-Z0-9._-]+')
            ->name('r20.f17.partitions.show');
    });
