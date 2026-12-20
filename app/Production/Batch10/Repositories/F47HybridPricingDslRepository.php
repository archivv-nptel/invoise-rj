<?php

declare(strict_types=1);

namespace App\Production\Batch10\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F47 (Hybrid Seat+Usage+Min-Commit Pricing DSL).
 */
final class F47HybridPricingDslRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_hybrid_pricing_dsl_f47';
    }

    public function featureId(): string
    {
        return 'R20-F47';
    }
}
