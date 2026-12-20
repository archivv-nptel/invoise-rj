<?php

declare(strict_types=1);

namespace App\Production\Batch1\Repositories;

final class F02MultiCurrencyTaxRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_core_f02_state_f02';
    }

    public function featureId(): string
    {
        return 'R20-F02';
    }
}
