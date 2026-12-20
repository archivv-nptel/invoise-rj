<?php

declare(strict_types=1);

namespace App\Production\Batch14\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F70 (Historical Usage Pricing-Model Simulator).
 */
final class F70PricingSimulatorRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_pricing_simulator_f70';
    }

    public function featureId(): string
    {
        return 'R20-F70';
    }
}
