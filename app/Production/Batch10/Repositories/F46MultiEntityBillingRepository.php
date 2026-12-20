<?php

declare(strict_types=1);

namespace App\Production\Batch10\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F46 (Multi-Entity & Consolidated Billing Tree).
 */
final class F46MultiEntityBillingRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_multi_entity_billing_trees_f46';
    }

    public function featureId(): string
    {
        return 'R20-F46';
    }
}
