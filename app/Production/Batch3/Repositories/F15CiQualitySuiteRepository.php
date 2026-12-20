<?php

declare(strict_types=1);

namespace App\Production\Batch3\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F15CiQualitySuiteRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_ci_quality_snapshots_f15';
    }

    public function featureId(): string
    {
        return 'R20-F15';
    }
}
