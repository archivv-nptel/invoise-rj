<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\AccountingSyncStateRepository;
use Core\Accounting\AbiLensRegistry;
use Core\Accounting\AccountingSyncXeroQuickbooksTallyAdapter;
use Core\Accounting\AccountingSyncXeroQuickbooksTallyService;
use Core\Accounting\IsolateScheduler;
use Core\Accounting\TenantAuthorizer;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

class AccountingSyncServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(base_path('config/accounting_sync.php'), 'accounting_sync');

        $this->app->singleton(TenantAuthorizer::class, static function (): TenantAuthorizer {
            return new TenantAuthorizer();
        });

        $this->app->singleton(AbiLensRegistry::class, static function (): AbiLensRegistry {
            return new AbiLensRegistry();
        });

        $this->app->singleton(IsolateScheduler::class, static function (): IsolateScheduler {
            /** @var mixed $rawConfig */
            $rawConfig = config('accounting_sync.isolate', []);
            /** @var array<string, mixed> $isolateConfig */
            $isolateConfig = is_array($rawConfig) ? $rawConfig : [];

            return new IsolateScheduler(
                (float) ($isolateConfig['cpu_quota_ms'] ?? IsolateScheduler::DEFAULT_CPU_QUOTA_MS),
                (int) ($isolateConfig['memory_quota_bytes'] ?? IsolateScheduler::DEFAULT_MEMORY_QUOTA_BYTES),
                (float) ($isolateConfig['cold_start_budget_ms'] ?? IsolateScheduler::DEFAULT_COLD_START_BUDGET_MS),
                (int) ($isolateConfig['max_pool_size'] ?? IsolateScheduler::DEFAULT_MAX_POOL_SIZE)
            );
        });

        $this->app->singleton(
            AccountingSyncXeroQuickbooksTallyAdapter::class,
            static function (): AccountingSyncXeroQuickbooksTallyAdapter {
                /** @var mixed $rawConfig */
                $rawConfig = config('accounting_sync', []);
                /** @var array<string, mixed> $syncConfig */
                $syncConfig = is_array($rawConfig) ? $rawConfig : [];

                return new AccountingSyncXeroQuickbooksTallyAdapter($syncConfig);
            }
        );

        $this->app->singleton(AccountingSyncStateRepository::class, static function (): AccountingSyncStateRepository {
            return new AccountingSyncStateRepository();
        });

        $this->app->singleton(
            AccountingSyncXeroQuickbooksTallyService::class,
            static function (Application $app): AccountingSyncXeroQuickbooksTallyService {
                return new AccountingSyncXeroQuickbooksTallyService(
                    $app->make(TenantAuthorizer::class),
                    $app->make(IsolateScheduler::class),
                    $app->make(AbiLensRegistry::class),
                    $app->make(AccountingSyncXeroQuickbooksTallyAdapter::class),
                    $app->make(AccountingSyncStateRepository::class)
                );
            }
        );
    }

    public function boot(): void
    {
        $this->loadRoutesFrom(base_path('routes/r20_f08.php'));
    }
}
