<?php

declare(strict_types=1);

namespace App\Production\Batch15\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F71 (Hyper-Local Payment-Method Auto-Selector).
 */
final class F71HyperLocalPaymentRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_hyper_local_payment_f71';
    }

    public function featureId(): string
    {
        return 'R20-F71';
    }
}
