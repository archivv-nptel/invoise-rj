<?php

declare(strict_types=1);

namespace App\Production\Batch8\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F40 (Final Platform Integration — P1: Meridian Revenue OS).
 */
final class F40PlatformIntegrationRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_platform_integration_bindings_f40';
    }

    public function featureId(): string
    {
        return 'R20-F40';
    }
}
