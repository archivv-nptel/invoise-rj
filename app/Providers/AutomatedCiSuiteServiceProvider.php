<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\CiQualitySnapshotF15Repository;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteAdapter;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteSchema;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteService;
use CiSuite\Quality\ChecksumChain;
use CiSuite\Quality\IdorPropertyFuzzer;
use CiSuite\Quality\SchemaDriftDetector;
use CiSuite\Quality\TenantAuthorizer;
use Illuminate\Support\ServiceProvider;

final class AutomatedCiSuiteServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/automated_ci_suite.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'automated_ci_suite');
        }

        $this->app->singleton(ChecksumChain::class, static fn (): ChecksumChain => new ChecksumChain());
        $this->app->singleton(TenantAuthorizer::class, static fn (): TenantAuthorizer => new TenantAuthorizer());
        $this->app->singleton(SchemaDriftDetector::class, static fn (): SchemaDriftDetector => new SchemaDriftDetector());
        $this->app->singleton(
            AutomatedContractLoadRegressionCiSuiteSchema::class,
            static fn (): AutomatedContractLoadRegressionCiSuiteSchema => new AutomatedContractLoadRegressionCiSuiteSchema()
        );
        $this->app->singleton(
            CiQualitySnapshotF15Repository::class,
            static fn (): CiQualitySnapshotF15Repository => new CiQualitySnapshotF15Repository()
        );

        $this->app->singleton(IdorPropertyFuzzer::class, function (): IdorPropertyFuzzer {
            $cfg = config('automated_ci_suite.sla', []);
            $slaCfg = is_array($cfg) ? $cfg : [];

            return new IdorPropertyFuzzer(
                authorizer: $this->app->make(TenantAuthorizer::class),
                maxRuntimeSlaSeconds: is_numeric($slaCfg['max_runtime_seconds'] ?? null)
                    ? (float) $slaCfg['max_runtime_seconds']
                    : IdorPropertyFuzzer::MAX_RUNTIME_SLA_SECONDS
            );
        });

        $this->app->singleton(
            AutomatedContractLoadRegressionCiSuiteAdapter::class,
            function (): AutomatedContractLoadRegressionCiSuiteAdapter {
                $cfg = config('automated_ci_suite.adapter', []);
                $adapterCfg = is_array($cfg) ? $cfg : [];

                $rawHosts = $adapterCfg['allowed_hosts'] ?? [];
                $allowedHosts = [];
                if (is_array($rawHosts)) {
                    foreach ($rawHosts as $host) {
                        if (is_string($host) && trim($host) !== '') {
                            $allowedHosts[] = trim($host);
                        }
                    }
                }

                return new AutomatedContractLoadRegressionCiSuiteAdapter(
                    standaloneMode: (bool) ($adapterCfg['standalone_mode'] ?? true),
                    brokerEndpoint: is_string($adapterCfg['broker_endpoint'] ?? null) ? $adapterCfg['broker_endpoint'] : null,
                    mtlsEnabled: (bool) ($adapterCfg['mtls_enabled'] ?? false),
                    clientCertPath: is_string($adapterCfg['client_cert_path'] ?? null) ? $adapterCfg['client_cert_path'] : null,
                    clientKeyPath: is_string($adapterCfg['client_key_path'] ?? null) ? $adapterCfg['client_key_path'] : null,
                    caBundlePath: is_string($adapterCfg['ca_bundle_path'] ?? null) ? $adapterCfg['ca_bundle_path'] : null,
                    allowedHosts: $allowedHosts,
                    timeoutMs: is_numeric($adapterCfg['timeout_ms'] ?? null) ? (int) $adapterCfg['timeout_ms'] : 250,
                    failureThreshold: is_numeric($adapterCfg['failure_threshold'] ?? null) ? (int) $adapterCfg['failure_threshold'] : 3,
                    resetTimeoutSeconds: is_numeric($adapterCfg['reset_timeout_seconds'] ?? null) ? (int) $adapterCfg['reset_timeout_seconds'] : 30
                );
            }
        );

        $this->app->singleton(
            AutomatedContractLoadRegressionCiSuiteService::class,
            function (): AutomatedContractLoadRegressionCiSuiteService {
                return new AutomatedContractLoadRegressionCiSuiteService(
                    schema: $this->app->make(AutomatedContractLoadRegressionCiSuiteSchema::class),
                    driftDetector: $this->app->make(SchemaDriftDetector::class),
                    idorFuzzer: $this->app->make(IdorPropertyFuzzer::class),
                    authorizer: $this->app->make(TenantAuthorizer::class),
                    checksumChain: $this->app->make(ChecksumChain::class),
                    adapter: $this->app->make(AutomatedContractLoadRegressionCiSuiteAdapter::class),
                    repository: $this->app->make(CiQualitySnapshotF15Repository::class)
                );
            }
        );
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f15.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
