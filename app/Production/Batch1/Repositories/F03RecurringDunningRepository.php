<?php

declare(strict_types=1);

namespace App\Production\Batch1\Repositories;

final class F03RecurringDunningRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_core_f03_state_f03';
    }

    public function featureId(): string
    {
        return 'R20-F03';
    }
}
