<?php

declare(strict_types=1);

use App\Http\Middleware\InvoiseProdAuthMiddleware;
use App\Production\Batch6\Controllers\F27SsoScimAuditController;
use Illuminate\Support\Facades\Route;

/**
 * Isolated R20-F27 (SSO (SAML/OIDC), SCIM & Immutable Audit Log) Dedicated Validated REST Route + Roadmap Slug Alias.
 */
Route::prefix('api/v2/invoise_rj')
    ->middleware([InvoiseProdAuthMiddleware::class])
    ->group(function (): void {
        foreach (['sso-scim-audit', 'sso-saml-oidc-scim-immutable-audit-log'] as $slug) {
            Route::post($slug, [F27SsoScimAuditController::class, 'execute']);
            Route::get($slug, [F27SsoScimAuditController::class, 'index']);
            Route::get($slug . '/{id}', [F27SsoScimAuditController::class, 'show']);
            Route::put($slug . '/{id}', [F27SsoScimAuditController::class, 'update']);
            Route::delete($slug . '/{id}', [F27SsoScimAuditController::class, 'destroy']);
        }
    });
