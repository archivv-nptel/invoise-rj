<?php

declare(strict_types=1);

namespace App\Production\Batch12\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F60 (Real-Time SaaS ARR/NRR/Deferred-Rev Engine).
 */
final class F60RealtimeArrNrrRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_realtime_arr_nrr_f60';
    }

    public function featureId(): string
    {
        return 'R20-F60';
    }
}
