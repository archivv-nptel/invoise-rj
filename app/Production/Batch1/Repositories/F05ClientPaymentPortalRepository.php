<?php

declare(strict_types=1);

namespace App\Production\Batch1\Repositories;

final class F05ClientPaymentPortalRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_core_f05_state_f05';
    }

    public function featureId(): string
    {
        return 'R20-F05';
    }
}
