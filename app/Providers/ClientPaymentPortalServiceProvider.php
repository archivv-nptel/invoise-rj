<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\ClientPaymentPortalStateRepository;
use Core\Client\CircuitBreaker;
use Core\Client\ClientSelfServicePaymentPortalsAdapter;
use Core\Client\ClientSelfServicePaymentPortalsSchema;
use Core\Client\ClientSelfServicePaymentPortalsService;
use Core\Client\FeatureFlags;
use Core\Client\TenantAuthorizer;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

class ClientPaymentPortalServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            dirname(__DIR__, 2) . '/config/client_payment_portal.php',
            'client_payment_portal'
        );

        $this->app->singleton(
            FeatureFlags::class,
            static fn (): FeatureFlags => new FeatureFlags()
        );

        $this->app->singleton(
            CircuitBreaker::class,
            static fn (): CircuitBreaker => new CircuitBreaker()
        );

        $this->app->singleton(ClientSelfServicePaymentPortalsSchema::class);

        $this->app->singleton(
            ClientSelfServicePaymentPortalsAdapter::class,
            static function (Application $app): ClientSelfServicePaymentPortalsAdapter {
                /** @var array<string, mixed> $config */
                $config = (array) config('client_payment_portal', []);

                $mode = is_string($config['mode'] ?? null)
                    ? $config['mode']
                    : ClientSelfServicePaymentPortalsAdapter::MODE_STANDALONE_L1;
                $endpoint = is_string($config['endpoint'] ?? null) && $config['endpoint'] !== ''
                    ? $config['endpoint']
                    : null;
                $allowedHosts = is_array($config['allowed_hosts'] ?? null)
                    ? array_values(array_filter($config['allowed_hosts'], static fn ($h): bool => is_string($h) && $h !== ''))
                    : [];
                $mtlsConfig = is_array($config['mtls'] ?? null) ? $config['mtls'] : null;
                $maxRetries = is_numeric($config['max_retries'] ?? null) ? (int) $config['max_retries'] : 2;

                return new ClientSelfServicePaymentPortalsAdapter(
                    mode: $mode,
                    endpoint: $endpoint,
                    allowedHosts: $allowedHosts,
                    mtlsConfig: $mtlsConfig,
                    circuitBreaker: $app->make(CircuitBreaker::class),
                    maxRetries: $maxRetries
                );
            }
        );

        $this->app->singleton(
            ClientSelfServicePaymentPortalsService::class,
            static fn (Application $app): ClientSelfServicePaymentPortalsService => new ClientSelfServicePaymentPortalsService(
                schema: $app->make(ClientSelfServicePaymentPortalsSchema::class),
                featureFlags: $app->make(FeatureFlags::class),
                adapter: $app->make(ClientSelfServicePaymentPortalsAdapter::class)
            )
        );
        $this->app->singleton(TenantAuthorizer::class);
        $this->app->singleton(ClientPaymentPortalStateRepository::class);
    }

    public function boot(): void
    {
        $this->loadRoutesFrom(dirname(__DIR__, 2) . '/routes/r20_f05.php');
    }
}
