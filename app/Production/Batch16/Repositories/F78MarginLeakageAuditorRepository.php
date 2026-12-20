<?php

declare(strict_types=1);

namespace App\Production\Batch16\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F78 (Autonomous Margin-Leakage & Unbilled Auditor).
 */
final class F78MarginLeakageAuditorRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_margin_leakage_auditor_f78';
    }

    public function featureId(): string
    {
        return 'R20-F78';
    }
}
