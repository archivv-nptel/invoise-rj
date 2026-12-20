<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch9\Controllers\F41BillableMetricsSqlController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F41 (ClickHouse SQL Billable Metrics Engine) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['billable-metrics-sql', 'clickhouse-sql-billable-metrics-engine'] as $slug) {
            Route::post($slug, [F41BillableMetricsSqlController::class, 'execute']);
            Route::get($slug, [F41BillableMetricsSqlController::class, 'index']);
            Route::get($slug . '/{id}', [F41BillableMetricsSqlController::class, 'show']);
            Route::put($slug . '/{id}', [F41BillableMetricsSqlController::class, 'update']);
            Route::delete($slug . '/{id}', [F41BillableMetricsSqlController::class, 'destroy']);
        }
    });
