<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\SearchSyncCheckpointF14Repository;
use Illuminate\Support\ServiceProvider;
use Search\Meili\Bm25LexicalScorer;
use Search\Meili\ChecksumChain;
use Search\Meili\HybridRrfRanker;
use Search\Meili\R24HybridLexicalVectorSearchAdapterAdapter;
use Search\Meili\R24HybridLexicalVectorSearchAdapterSchema;
use Search\Meili\R24HybridLexicalVectorSearchAdapterService;
use Search\Meili\TenantAuthorizer;

final class R24HybridSearchServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/r24_hybrid_search.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'r24_hybrid_search');
        }

        $this->app->singleton(ChecksumChain::class, static fn (): ChecksumChain => new ChecksumChain());
        $this->app->singleton(TenantAuthorizer::class, static fn (): TenantAuthorizer => new TenantAuthorizer());
        $this->app->singleton(
            R24HybridLexicalVectorSearchAdapterSchema::class,
            static fn (): R24HybridLexicalVectorSearchAdapterSchema => new R24HybridLexicalVectorSearchAdapterSchema()
        );
        $this->app->singleton(
            SearchSyncCheckpointF14Repository::class,
            static fn (): SearchSyncCheckpointF14Repository => new SearchSyncCheckpointF14Repository()
        );

        $this->app->singleton(Bm25LexicalScorer::class, function (): Bm25LexicalScorer {
            $cfg = config('r24_hybrid_search.bm25', []);
            $bm25Cfg = is_array($cfg) ? $cfg : [];

            return new Bm25LexicalScorer(
                k1: is_numeric($bm25Cfg['k1'] ?? null)
                    ? (float) $bm25Cfg['k1']
                    : Bm25LexicalScorer::DEFAULT_K1,
                b: is_numeric($bm25Cfg['b'] ?? null)
                    ? (float) $bm25Cfg['b']
                    : Bm25LexicalScorer::DEFAULT_B
            );
        });

        $this->app->singleton(HybridRrfRanker::class, function (): HybridRrfRanker {
            $cfg = config('r24_hybrid_search.ranking', []);
            $rankCfg = is_array($cfg) ? $cfg : [];

            return new HybridRrfRanker(
                bm25Scorer: $this->app->make(Bm25LexicalScorer::class),
                defaultRrfK: is_numeric($rankCfg['rrf_k'] ?? null)
                    ? (int) $rankCfg['rrf_k']
                    : HybridRrfRanker::DEFAULT_RRF_K,
                p95SlaMs: is_numeric($rankCfg['p95_sla_ms'] ?? null)
                    ? (float) $rankCfg['p95_sla_ms']
                    : HybridRrfRanker::P95_SLA_MS
            );
        });

        $this->app->singleton(
            R24HybridLexicalVectorSearchAdapterAdapter::class,
            function (): R24HybridLexicalVectorSearchAdapterAdapter {
                $cfg = config('r24_hybrid_search.adapter', []);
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

                return new R24HybridLexicalVectorSearchAdapterAdapter(
                    standaloneMode: (bool) ($adapterCfg['standalone_mode'] ?? true),
                    vectorEndpoint: is_string($adapterCfg['vector_endpoint'] ?? null) ? $adapterCfg['vector_endpoint'] : null,
                    mtlsEnabled: (bool) ($adapterCfg['mtls_enabled'] ?? false),
                    clientCertPath: is_string($adapterCfg['client_cert_path'] ?? null) ? $adapterCfg['client_cert_path'] : null,
                    clientKeyPath: is_string($adapterCfg['client_key_path'] ?? null) ? $adapterCfg['client_key_path'] : null,
                    caBundlePath: is_string($adapterCfg['ca_bundle_path'] ?? null) ? $adapterCfg['ca_bundle_path'] : null,
                    allowedHosts: $allowedHosts,
                    timeoutMs: is_numeric($adapterCfg['timeout_ms'] ?? null) ? (int) $adapterCfg['timeout_ms'] : 200,
                    failureThreshold: is_numeric($adapterCfg['failure_threshold'] ?? null) ? (int) $adapterCfg['failure_threshold'] : 3,
                    resetTimeoutSeconds: is_numeric($adapterCfg['reset_timeout_seconds'] ?? null) ? (int) $adapterCfg['reset_timeout_seconds'] : 30
                );
            }
        );

        $this->app->singleton(
            R24HybridLexicalVectorSearchAdapterService::class,
            function (): R24HybridLexicalVectorSearchAdapterService {
                return new R24HybridLexicalVectorSearchAdapterService(
                    schema: $this->app->make(R24HybridLexicalVectorSearchAdapterSchema::class),
                    ranker: $this->app->make(HybridRrfRanker::class),
                    authorizer: $this->app->make(TenantAuthorizer::class),
                    checksumChain: $this->app->make(ChecksumChain::class),
                    adapter: $this->app->make(R24HybridLexicalVectorSearchAdapterAdapter::class),
                    repository: $this->app->make(SearchSyncCheckpointF14Repository::class)
                );
            }
        );
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f14.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
