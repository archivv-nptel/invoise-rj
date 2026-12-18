<?php

declare(strict_types=1);

namespace App\Providers;

use Api\Mcp\CapabilityTokenVerifier;
use Api\Mcp\HitlApprovalStateMachine;
use Api\Mcp\ToolSchemaValidator;
use Api\Mcp\TypedMcpServerToolSchemaContractAdapter;
use Api\Mcp\TypedMcpServerToolSchemaContractSchema;
use Api\Mcp\TypedMcpServerToolSchemaContractService;
use App\Repositories\McpToolInvocationF12Repository;
use Illuminate\Support\ServiceProvider;

final class TypedMcpServerServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/typed_mcp_server.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'typed_mcp_server');
        }

        $this->app->singleton(ToolSchemaValidator::class, static function (): ToolSchemaValidator {
            return new ToolSchemaValidator();
        });

        $this->app->singleton(CapabilityTokenVerifier::class, static function (): CapabilityTokenVerifier {
            $secret = config('typed_mcp_server.capability_secret');

            return new CapabilityTokenVerifier(is_string($secret) ? $secret : null);
        });

        $this->app->singleton(HitlApprovalStateMachine::class, static function (): HitlApprovalStateMachine {
            return new HitlApprovalStateMachine();
        });

        $this->app->singleton(TypedMcpServerToolSchemaContractSchema::class, static function (): TypedMcpServerToolSchemaContractSchema {
            return new TypedMcpServerToolSchemaContractSchema();
        });

        $this->app->singleton(TypedMcpServerToolSchemaContractAdapter::class, static function (): TypedMcpServerToolSchemaContractAdapter {
            $standalone = (bool) config('typed_mcp_server.standalone_mode', true);
            $upstreamUrl = config('typed_mcp_server.upstream_url');
            $rawHosts = config('typed_mcp_server.allowed_hosts', []);
            $allowedHosts = [];
            if (is_array($rawHosts)) {
                foreach ($rawHosts as $host) {
                    if (is_string($host) && trim($host) !== '') {
                        $allowedHosts[] = trim($host);
                    }
                }
            }

            $threshold = config('typed_mcp_server.circuit_breaker.failure_threshold', 3);
            $recovery = config('typed_mcp_server.circuit_breaker.recovery_seconds', 30);
            $certPath = config('typed_mcp_server.mtls.cert_path');
            $keyPath = config('typed_mcp_server.mtls.key_path');
            $caPath = config('typed_mcp_server.mtls.ca_path');

            return new TypedMcpServerToolSchemaContractAdapter(
                $standalone,
                is_string($upstreamUrl) ? $upstreamUrl : null,
                $allowedHosts,
                is_int($threshold) ? $threshold : 3,
                is_int($recovery) ? $recovery : 30,
                is_string($certPath) ? $certPath : null,
                is_string($keyPath) ? $keyPath : null,
                is_string($caPath) ? $caPath : null
            );
        });

        $this->app->singleton(McpToolInvocationF12Repository::class, static function (): McpToolInvocationF12Repository {
            return new McpToolInvocationF12Repository();
        });

        $this->app->singleton(TypedMcpServerToolSchemaContractService::class, function (): TypedMcpServerToolSchemaContractService {
            return new TypedMcpServerToolSchemaContractService(
                $this->app->make(ToolSchemaValidator::class),
                $this->app->make(CapabilityTokenVerifier::class),
                $this->app->make(HitlApprovalStateMachine::class),
                $this->app->make(TypedMcpServerToolSchemaContractSchema::class),
                $this->app->make(TypedMcpServerToolSchemaContractAdapter::class),
                $this->app->make(McpToolInvocationF12Repository::class)
            );
        });
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f12.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }

        $migrationsPath = base_path('database/migrations');
        if (is_dir($migrationsPath)) {
            $this->loadMigrationsFrom($migrationsPath);
        }
    }
}
