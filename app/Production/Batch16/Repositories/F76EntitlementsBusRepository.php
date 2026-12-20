<?php

declare(strict_types=1);

namespace App\Production\Batch16\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F76 (Real-Time Billing-to-R22 Entitlements Bus).
 */
final class F76EntitlementsBusRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_entitlements_bus_f76';
    }

    public function featureId(): string
    {
        return 'R20-F76';
    }
}
