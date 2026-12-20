<?php

declare(strict_types=1);

namespace App\Production\Batch11\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F51 (AI Predictive Dunning & Recovery Engine).
 */
final class F51PredictiveDunningRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_predictive_dunning_f51';
    }

    public function featureId(): string
    {
        return 'R20-F51';
    }
}
