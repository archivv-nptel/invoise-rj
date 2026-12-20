<?php

declare(strict_types=1);

namespace App\Production\Batch6\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F26 (R25 Branded Email Edge & Inbound Reply Pipe).
 */
final class F26EmailEdgeRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_comms_delivery_log_f26';
    }

    public function featureId(): string
    {
        return 'R20-F26';
    }
}
