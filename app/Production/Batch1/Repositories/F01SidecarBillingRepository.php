<?php

declare(strict_types=1);

namespace App\Production\Batch1\Repositories;

final class F01SidecarBillingRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_core_f01_state_f01';
    }

    public function featureId(): string
    {
        return 'R20-F01';
    }
}
