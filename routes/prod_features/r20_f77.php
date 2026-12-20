<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch16\Controllers\F77McpBillingServerController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F77 (MCP Billing & AR-Intelligence Server) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['mcp-billing-server', 'mcp-billing-ar-intelligence-server'] as $slug) {
            Route::post($slug, [F77McpBillingServerController::class, 'execute']);
            Route::get($slug, [F77McpBillingServerController::class, 'index']);
            Route::get($slug . '/{id}', [F77McpBillingServerController::class, 'show']);
            Route::put($slug . '/{id}', [F77McpBillingServerController::class, 'update']);
            Route::delete($slug . '/{id}', [F77McpBillingServerController::class, 'destroy']);
        }
    });
