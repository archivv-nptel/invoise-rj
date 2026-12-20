<?php

declare(strict_types=1);

namespace App\Production\Batch4\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F17StoragePartitionRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_storage_partition_catalog_f17';
    }

    public function featureId(): string
    {
        return 'R20-F17';
    }
}
