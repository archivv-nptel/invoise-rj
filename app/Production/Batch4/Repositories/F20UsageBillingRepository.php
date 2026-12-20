<?php

declare(strict_types=1);

namespace App\Production\Batch4\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F20UsageBillingRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_billing_entitlements_f20';
    }

    public function featureId(): string
    {
        return 'R20-F20';
    }
}
