<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Validated Signing & Encryption Secrets (Environment-Backed Only)
    |--------------------------------------------------------------------------
    | Never hardcode production signing secrets in route handlers. Configure
    | INVOISE_SIGNING_SECRET and INVOISE_ENCRYPTION_KEY in the environment.
    */
    'signing_secret' => env('INVOISE_SIGNING_SECRET', ''),
    'encryption_key' => env('INVOISE_ENCRYPTION_KEY', ''),
    'require_strong_secret' => (bool) env('INVOISE_REQUIRE_STRONG_SECRET', true),
    'rate_limit_per_minute' => (int) env('INVOISE_PROD_RATE_LIMIT', 120),
    'circuit_breaker_threshold' => (int) env('INVOISE_CIRCUIT_BREAKER_THRESHOLD', 5),
    'circuit_breaker_window_seconds' => (int) env('INVOISE_CIRCUIT_BREAKER_WINDOW', 30),
];
