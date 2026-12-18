<?php

declare(strict_types=1);

namespace App\Providers;

use App\Repositories\StoragePartitionCatalogF17Repository;
use Db\Storage\ObjectStoreBackupManifest;
use Db\Storage\PostgresObjectStorePartitioningBackupAdapter;
use Db\Storage\PostgresObjectStorePartitioningBackupSchema;
use Db\Storage\PostgresObjectStorePartitioningBackupService;
use Db\Storage\TenantTimePartitionPlanner;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Support\ServiceProvider;

class StoragePartitionBackupServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $configPath = base_path('config/storage_partition_backup.php');
        if (is_file($configPath)) {
            $this->mergeConfigFrom($configPath, 'storage_partition_backup');
        }

        $this->app->singleton(TenantTimePartitionPlanner::class, function (): TenantTimePartitionPlanner {
            $buckets = config('storage_partition_backup.default_hash_buckets', TenantTimePartitionPlanner::DEFAULT_HASH_BUCKETS);

            return new TenantTimePartitionPlanner(
                is_int($buckets) ? $buckets : TenantTimePartitionPlanner::DEFAULT_HASH_BUCKETS
            );
        });

        $this->app->singleton(ObjectStoreBackupManifest::class, function (): ObjectStoreBackupManifest {
            $retentionDays = config('storage_partition_backup.default_pitr_retention_days', ObjectStoreBackupManifest::DEFAULT_RETENTION_DAYS);
            $bucketUri = config('storage_partition_backup.default_bucket_uri', 's3://meridian-invoise-rj-backups/r20-f17');
            $storageClass = config('storage_partition_backup.default_storage_class', ObjectStoreBackupManifest::DEFAULT_STORAGE_CLASS);

            return new ObjectStoreBackupManifest(
                is_int($retentionDays) ? $retentionDays : ObjectStoreBackupManifest::DEFAULT_RETENTION_DAYS,
                is_string($bucketUri) && trim($bucketUri) !== '' ? $bucketUri : 's3://meridian-invoise-rj-backups/r20-f17',
                is_string($storageClass) && trim($storageClass) !== '' ? $storageClass : ObjectStoreBackupManifest::DEFAULT_STORAGE_CLASS
            );
        });

        $this->app->singleton(PostgresObjectStorePartitioningBackupSchema::class, function (): PostgresObjectStorePartitioningBackupSchema {
            return new PostgresObjectStorePartitioningBackupSchema();
        });

        $this->app->singleton(PostgresObjectStorePartitioningBackupAdapter::class, function (): PostgresObjectStorePartitioningBackupAdapter {
            $config = config('storage_partition_backup', []);

            return new PostgresObjectStorePartitioningBackupAdapter(is_array($config) ? $config : []);
        });

        $this->app->singleton(StoragePartitionCatalogF17Repository::class, function (): StoragePartitionCatalogF17Repository {
            return new StoragePartitionCatalogF17Repository();
        });

        $this->app->singleton(PostgresObjectStorePartitioningBackupService::class, function (Application $app): PostgresObjectStorePartitioningBackupService {
            /** @var PostgresObjectStorePartitioningBackupSchema $schema */
            $schema = $app->make(PostgresObjectStorePartitioningBackupSchema::class);
            /** @var PostgresObjectStorePartitioningBackupAdapter $adapter */
            $adapter = $app->make(PostgresObjectStorePartitioningBackupAdapter::class);
            /** @var TenantTimePartitionPlanner $planner */
            $planner = $app->make(TenantTimePartitionPlanner::class);
            /** @var ObjectStoreBackupManifest $manifestBuilder */
            $manifestBuilder = $app->make(ObjectStoreBackupManifest::class);
            /** @var StoragePartitionCatalogF17Repository $repository */
            $repository = $app->make(StoragePartitionCatalogF17Repository::class);

            return new PostgresObjectStorePartitioningBackupService(
                $schema,
                $adapter,
                $planner,
                $manifestBuilder,
                $repository
            );
        });
    }

    public function boot(): void
    {
        $routesPath = base_path('routes/r20_f17.php');
        if (is_file($routesPath)) {
            $this->loadRoutesFrom($routesPath);
        }
    }
}
