<?php

declare(strict_types=1);

namespace App\Production\Batch10\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F50 (Smart Payment-Rail Router).
 */
final class F50PaymentRailRouterRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_smart_payment_rail_router_f50';
    }

    public function featureId(): string
    {
        return 'R20-F50';
    }
}
