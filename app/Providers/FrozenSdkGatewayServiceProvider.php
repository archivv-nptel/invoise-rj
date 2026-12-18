<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\ApiKeyGrantF16Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;
use Sdk\V1\ApiKeyGrantManager;
use Sdk\V1\FrozenContractCompatibilityChecker;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksAdapter;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksSchema;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksService;

class FrozenSdkGatewayServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/frozen_sdk_gateway.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'frozen_sdk_gateway');
        }

        $this->app->singleton(ApiKeyGrantManager::class, function (): ApiKeyGrantManager {
            $prefix = config('frozen_sdk_gateway.key_prefix', ApiKeyGrantManager::DEFAULT_KEY_PREFIX);
            $pepper = config('frozen_sdk_gateway.key_pepper', 'r20-f16-default-key-pepper');
            $defaultTtl = config('frozen_sdk_gateway.default_ttl_seconds', ApiKeyGrantManager::DEFAULT_TTL_SECONDS);

            return new ApiKeyGrantManager(
                is_string($prefix) && trim($prefix) !== '' ? $prefix : ApiKeyGrantManager::DEFAULT_KEY_PREFIX,
                is_string($pepper) && trim($pepper) !== '' ? $pepper : 'r20-f16-default-key-pepper',
                is_int($defaultTtl) ? $defaultTtl : ApiKeyGrantManager::DEFAULT_TTL_SECONDS
            );
        });

        $this->app->singleton(FrozenContractCompatibilityChecker::class, function (): FrozenContractCompatibilityChecker {
            return new FrozenContractCompatibilityChecker();
        });

        $this->app->singleton(FrozenV10OpenapiGrpcTypedClientSdksSchema::class, function (): FrozenV10OpenapiGrpcTypedClientSdksSchema {
            return new FrozenV10OpenapiGrpcTypedClientSdksSchema();
        });

        $this->app->singleton(FrozenV10OpenapiGrpcTypedClientSdksAdapter::class, function (): FrozenV10OpenapiGrpcTypedClientSdksAdapter {
            $config = config('frozen_sdk_gateway', []);

            return new FrozenV10OpenapiGrpcTypedClientSdksAdapter(is_array($config) ? $config : []);
        });

        $this->app->singleton(ApiKeyGrantF16Repository::class, function (): ApiKeyGrantF16Repository {
            return new ApiKeyGrantF16Repository();
        });

        $this->app->singleton(FrozenV10OpenapiGrpcTypedClientSdksService::class, function (Application $app): FrozenV10OpenapiGrpcTypedClientSdksService {
            /** @var FrozenV10OpenapiGrpcTypedClientSdksSchema $schema */
            $schema = $app->make(FrozenV10OpenapiGrpcTypedClientSdksSchema::class);
            /** @var FrozenV10OpenapiGrpcTypedClientSdksAdapter $adapter */
            $adapter = $app->make(FrozenV10OpenapiGrpcTypedClientSdksAdapter::class);
            /** @var ApiKeyGrantManager $grantManager */
            $grantManager = $app->make(ApiKeyGrantManager::class);
            /** @var FrozenContractCompatibilityChecker $compatibilityChecker */
            $compatibilityChecker = $app->make(FrozenContractCompatibilityChecker::class);
            /** @var ApiKeyGrantF16Repository $repository */
            $repository = $app->make(ApiKeyGrantF16Repository::class);

            return new FrozenV10OpenapiGrpcTypedClientSdksService(
                $schema,
                $adapter,
                $grantManager,
                $compatibilityChecker,
                $repository
            );
        });
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f16.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
