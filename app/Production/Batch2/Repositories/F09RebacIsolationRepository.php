<?php

declare(strict_types=1);

namespace App\Production\Batch2\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F09RebacIsolationRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_reliability_incidents_f09';
    }

    public function featureId(): string
    {
        return 'R20-F09';
    }
}
