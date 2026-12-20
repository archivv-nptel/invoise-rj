<?php

declare(strict_types=1);

namespace App\Production\Batch12\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F59 (Churn-Save Pause & Downgrade Flow Engine).
 */
final class F59ChurnSaveFlowRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_churn_save_flow_f59';
    }

    public function featureId(): string
    {
        return 'R20-F59';
    }
}
