<?php

declare(strict_types=1);

namespace App\Production\Batch2\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F06QuoteSignatureRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_core_f06_state_f06';
    }

    public function featureId(): string
    {
        return 'R20-F06';
    }
}
