<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\ReliabilityIncidentF09Repository;
use Auth\Rebac\AdaptiveTokenBucket;
use Auth\Rebac\R22AuthzedRebacTenantIsolationAdapter;
use Auth\Rebac\R22AuthzedRebacTenantIsolationService;
use Auth\Rebac\RebacTupleEvaluator;
use Auth\Rebac\SlidingWindowCircuitBreaker;
use Auth\Rebac\TransactionalOutbox;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

class R22AuthzedRebacServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(
            base_path('config/r22_authzed_rebac.php'),
            'r22_authzed_rebac',
        );

        $this->app->singleton(SlidingWindowCircuitBreaker::class, static function (): SlidingWindowCircuitBreaker {
            $raw = config('r22_authzed_rebac.circuit_breaker', []);
            $cfg = is_array($raw) ? $raw : [];

            $failureThreshold = isset($cfg['failure_threshold']) && is_numeric($cfg['failure_threshold'])
                ? (int) $cfg['failure_threshold']
                : 5;
            $windowSeconds = isset($cfg['window_seconds']) && is_numeric($cfg['window_seconds'])
                ? (int) $cfg['window_seconds']
                : 30;
            $recoveryTimeoutSeconds = isset($cfg['recovery_timeout_seconds']) && is_numeric($cfg['recovery_timeout_seconds'])
                ? (int) $cfg['recovery_timeout_seconds']
                : 30;
            $halfOpenSuccesses = isset($cfg['half_open_success_threshold']) && is_numeric($cfg['half_open_success_threshold'])
                ? (int) $cfg['half_open_success_threshold']
                : 1;

            return new SlidingWindowCircuitBreaker(
                $failureThreshold,
                $windowSeconds,
                $recoveryTimeoutSeconds,
                $halfOpenSuccesses,
            );
        });

        $this->app->singleton(AdaptiveTokenBucket::class, static function (): AdaptiveTokenBucket {
            $raw = config('r22_authzed_rebac.rate_limiter', []);
            $cfg = is_array($raw) ? $raw : [];

            $capacity = isset($cfg['capacity']) && is_numeric($cfg['capacity']) ? (int) $cfg['capacity'] : 100;
            $refillRate = isset($cfg['refill_rate_per_second']) && is_numeric($cfg['refill_rate_per_second'])
                ? (float) $cfg['refill_rate_per_second']
                : 20.0;
            $minCapacity = isset($cfg['min_capacity']) && is_numeric($cfg['min_capacity']) ? (int) $cfg['min_capacity'] : 10;
            $maxCapacity = isset($cfg['max_capacity']) && is_numeric($cfg['max_capacity']) ? (int) $cfg['max_capacity'] : 250;

            return new AdaptiveTokenBucket($capacity, $refillRate, $minCapacity, $maxCapacity);
        });

        $this->app->singleton(RebacTupleEvaluator::class, static fn (): RebacTupleEvaluator => new RebacTupleEvaluator());

        $this->app->singleton(TransactionalOutbox::class, static fn (): TransactionalOutbox => new TransactionalOutbox());

        $this->app->singleton(
            R22AuthzedRebacTenantIsolationAdapter::class,
            static function (Application $app): R22AuthzedRebacTenantIsolationAdapter {
                $raw = config('r22_authzed_rebac', []);
                $cfg = is_array($raw) ? $raw : [];

                return new R22AuthzedRebacTenantIsolationAdapter(
                    $app->make(SlidingWindowCircuitBreaker::class),
                    $cfg,
                );
            },
        );

        $this->app->singleton(
            ReliabilityIncidentF09Repository::class,
            static fn (): ReliabilityIncidentF09Repository => new ReliabilityIncidentF09Repository(),
        );

        $this->app->singleton(
            R22AuthzedRebacTenantIsolationService::class,
            static function (Application $app): R22AuthzedRebacTenantIsolationService {
                $repository = $app->make(ReliabilityIncidentF09Repository::class);

                return new R22AuthzedRebacTenantIsolationService(
                    $app->make(R22AuthzedRebacTenantIsolationAdapter::class),
                    $app->make(RebacTupleEvaluator::class),
                    $app->make(AdaptiveTokenBucket::class),
                    $app->make(TransactionalOutbox::class),
                    static fn (string $tenantId, string $idempotencyKey): ?array => $repository->findByTenantAndIdempotencyKey($tenantId, $idempotencyKey),
                    static fn (string $id): ?array => $repository->findById($id),
                    static function (array $record) use ($repository): void {
                        $repository->save($record);
                    },
                    static fn (string $tenantId): ?string => $repository->latestAuditChecksumForTenant($tenantId),
                    static function (string $id, string $status, array $payload) use ($repository): void {
                        $repository->updateStatus($id, $status, $payload);
                    },
                );
            },
        );
    }

    public function boot(): void
    {
        $this->loadRoutesFrom(base_path('routes/r20_f09.php'));
    }
}
