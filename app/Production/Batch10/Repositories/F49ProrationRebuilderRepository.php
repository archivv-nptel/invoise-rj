<?php

declare(strict_types=1);

namespace App\Production\Batch10\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F49 (Mid-Cycle Proration & Backdated Rebuilder).
 */
final class F49ProrationRebuilderRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_proration_rebuilder_f49';
    }

    public function featureId(): string
    {
        return 'R20-F49';
    }
}
