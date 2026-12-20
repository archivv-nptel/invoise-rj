<?php

declare(strict_types=1);

namespace App\Production\Batch5\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F25FeatureFlagsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_experiment_assignments_f25';
    }

    public function featureId(): string
    {
        return 'R20-F25';
    }
}
