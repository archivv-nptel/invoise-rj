<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch3\Controllers\F12McpGatewayController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F12 (Typed MCP Server & Tool-Schema Contract) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['mcp-gateway', 'typed-mcp-server-tool-schema-contract'] as $slug) {
            Route::post($slug, [F12McpGatewayController::class, 'execute']);
            Route::get($slug, [F12McpGatewayController::class, 'index']);
            Route::get($slug . '/{id}', [F12McpGatewayController::class, 'show']);
            Route::put($slug . '/{id}', [F12McpGatewayController::class, 'update']);
            Route::delete($slug . '/{id}', [F12McpGatewayController::class, 'destroy']);
        }
    });
