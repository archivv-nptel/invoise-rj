<?php

declare(strict_types=1);

namespace App\Production\Batch2\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F07BankReconciliationRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_core_f07_state_f07';
    }

    public function featureId(): string
    {
        return 'R20-F07';
    }
}
