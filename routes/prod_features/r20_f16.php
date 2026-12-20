<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch4\Controllers\F16SdkV1Controller;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F16 (Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['sdk-v1', 'frozen-v1-0-openapi-grpc-typed-client-sdks'] as $slug) {
            Route::post($slug, [F16SdkV1Controller::class, 'execute']);
            Route::get($slug, [F16SdkV1Controller::class, 'index']);
            Route::get($slug . '/{id}', [F16SdkV1Controller::class, 'show']);
            Route::put($slug . '/{id}', [F16SdkV1Controller::class, 'update']);
            Route::delete($slug . '/{id}', [F16SdkV1Controller::class, 'destroy']);
        }
    });
