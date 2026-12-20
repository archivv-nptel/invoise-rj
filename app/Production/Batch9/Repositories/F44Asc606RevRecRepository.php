<?php

declare(strict_types=1);

namespace App\Production\Batch9\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F44 (Automated ASC 606 / IFRS 15 RevRec Engine).
 */
final class F44Asc606RevRecRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_asc606_revrec_schedules_f44';
    }

    public function featureId(): string
    {
        return 'R20-F44';
    }
}
