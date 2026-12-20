<?php

declare(strict_types=1);

namespace App\Production\Batch16\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F79 (Open-Weight AI Model Research & Registry).
 */
final class F79OpenWeightAiModelsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_open_weight_ai_models_f79';
    }

    public function featureId(): string
    {
        return 'R20-F79';
    }
}
