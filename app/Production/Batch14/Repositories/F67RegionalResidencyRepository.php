<?php

declare(strict_types=1);

namespace App\Production\Batch14\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F67 (Regional Residency & R08 PCI-Free Vault).
 */
final class F67RegionalResidencyRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_regional_residency_f67';
    }

    public function featureId(): string
    {
        return 'R20-F67';
    }
}
