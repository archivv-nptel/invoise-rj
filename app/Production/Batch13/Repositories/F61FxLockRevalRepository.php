<?php

declare(strict_types=1);

namespace App\Production\Batch13\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F61 (Multi-Currency FX Lock & Gain/Loss Reval).
 */
final class F61FxLockRevalRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_fx_lock_reval_f61';
    }

    public function featureId(): string
    {
        return 'R20-F61';
    }
}
