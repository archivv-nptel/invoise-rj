<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Security\InvoiseAuthGuard;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Production API authentication, tenant isolation, and RBAC middleware.
 * Always emits Cache-Control: no-store on responses.
 */
final class InvoiseProdAuthMiddleware
{
    public function __construct(
        private readonly InvoiseAuthGuard $guard,
    ) {
    }

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string ...$requiredRoles): Response
    {
        $bodyTenant = $request->input('tenant_id');
        $requestedTenant = is_string($bodyTenant) ? $bodyTenant : null;

        $result = $this->guard->authenticate($request, $requiredRoles, $requestedTenant);

        if (! $result->authenticated || $result->principal === null) {
            return response()
                ->json($result->toErrorPayload(), $result->statusCode)
                ->header('Cache-Control', 'no-store');
        }

        $request->attributes->set('invoise_principal', $result->principal);

        $response = $next($request);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
