<?php

declare(strict_types=1);

namespace App\Production\Batch8\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F36 (Active-Active Multi-Region Geo-Replication).
 */
final class F36MultiRegionGeoRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_regional_shard_directory_f36';
    }

    public function featureId(): string
    {
        return 'R20-F36';
    }
}
