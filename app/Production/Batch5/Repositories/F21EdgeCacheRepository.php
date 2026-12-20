<?php

declare(strict_types=1);

namespace App\Production\Batch5\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F21EdgeCacheRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_perf_benchmark_runs_f21';
    }

    public function featureId(): string
    {
        return 'R20-F21';
    }
}
