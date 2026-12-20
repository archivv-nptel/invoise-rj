<?php

declare(strict_types=1);

namespace App\Production\Batch7\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F31 (Air-Gapped Sovereign Docker/Helm Bundle).
 */
final class F31SovereignBundleRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_deployment_release_meta_f31';
    }

    public function featureId(): string
    {
        return 'R20-F31';
    }
}
