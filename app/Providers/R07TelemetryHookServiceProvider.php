<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\TelemetrySloWindowF11Repository;
use Illuminate\Support\ServiceProvider;
use Telemetry\Otel\AdaptiveTraceSampler;
use Telemetry\Otel\ChecksumChain;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookAdapter;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookSchema;
use Telemetry\Otel\R07TelemetryErrorUsageMeteringHookService;
use Telemetry\Otel\SloWindowAggregator;
use Telemetry\Otel\TenantAuthorizer;

final class R07TelemetryHookServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/r07_telemetry_hook.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'r07_telemetry_hook');
        }

        $this->app->singleton(ChecksumChain::class, static fn (): ChecksumChain => new ChecksumChain());
        $this->app->singleton(TenantAuthorizer::class, static fn (): TenantAuthorizer => new TenantAuthorizer());
        $this->app->singleton(
            R07TelemetryErrorUsageMeteringHookSchema::class,
            static fn (): R07TelemetryErrorUsageMeteringHookSchema => new R07TelemetryErrorUsageMeteringHookSchema()
        );
        $this->app->singleton(
            TelemetrySloWindowF11Repository::class,
            static fn (): TelemetrySloWindowF11Repository => new TelemetrySloWindowF11Repository()
        );

        $this->app->singleton(AdaptiveTraceSampler::class, function (): AdaptiveTraceSampler {
            $cfg = config('r07_telemetry_hook.sampler', []);
            $samplerCfg = is_array($cfg) ? $cfg : [];

            return new AdaptiveTraceSampler(
                defaultNominalSampleRate: is_numeric($samplerCfg['nominal_sample_rate'] ?? null)
                    ? (float) $samplerCfg['nominal_sample_rate']
                    : AdaptiveTraceSampler::DEFAULT_NOMINAL_SAMPLE_RATE,
                defaultHighLatencyThresholdMs: is_numeric($samplerCfg['high_latency_threshold_ms'] ?? null)
                    ? (float) $samplerCfg['high_latency_threshold_ms']
                    : AdaptiveTraceSampler::DEFAULT_HIGH_LATENCY_THRESHOLD_MS,
                defaultCostAnomalyThresholdUsd: is_numeric($samplerCfg['cost_anomaly_threshold_usd'] ?? null)
                    ? (float) $samplerCfg['cost_anomaly_threshold_usd']
                    : AdaptiveTraceSampler::DEFAULT_COST_ANOMALY_THRESHOLD_USD,
                defaultTokenAnomalyThreshold: is_numeric($samplerCfg['token_anomaly_threshold'] ?? null)
                    ? (int) $samplerCfg['token_anomaly_threshold']
                    : AdaptiveTraceSampler::DEFAULT_TOKEN_ANOMALY_THRESHOLD
            );
        });

        $this->app->singleton(SloWindowAggregator::class, function (): SloWindowAggregator {
            $cfg = config('r07_telemetry_hook.slo', []);
            $sloCfg = is_array($cfg) ? $cfg : [];

            return new SloWindowAggregator(
                maxCpuOverheadPct: is_numeric($sloCfg['max_cpu_overhead_pct'] ?? null)
                    ? (float) $sloCfg['max_cpu_overhead_pct']
                    : SloWindowAggregator::MAX_CPU_OVERHEAD_PCT,
                defaultSloTarget: is_numeric($sloCfg['default_target'] ?? null)
                    ? (float) $sloCfg['default_target']
                    : SloWindowAggregator::DEFAULT_SLO_TARGET
            );
        });

        $this->app->singleton(
            R07TelemetryErrorUsageMeteringHookAdapter::class,
            function (): R07TelemetryErrorUsageMeteringHookAdapter {
                $cfg = config('r07_telemetry_hook.adapter', []);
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

                return new R07TelemetryErrorUsageMeteringHookAdapter(
                    standaloneMode: (bool) ($adapterCfg['standalone_mode'] ?? true),
                    otlpEndpoint: is_string($adapterCfg['otlp_endpoint'] ?? null) ? $adapterCfg['otlp_endpoint'] : null,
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
            R07TelemetryErrorUsageMeteringHookService::class,
            function (): R07TelemetryErrorUsageMeteringHookService {
                return new R07TelemetryErrorUsageMeteringHookService(
                    schema: $this->app->make(R07TelemetryErrorUsageMeteringHookSchema::class),
                    sampler: $this->app->make(AdaptiveTraceSampler::class),
                    aggregator: $this->app->make(SloWindowAggregator::class),
                    authorizer: $this->app->make(TenantAuthorizer::class),
                    checksumChain: $this->app->make(ChecksumChain::class),
                    adapter: $this->app->make(R07TelemetryErrorUsageMeteringHookAdapter::class),
                    repository: $this->app->make(TelemetrySloWindowF11Repository::class)
                );
            }
        );
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f11.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
