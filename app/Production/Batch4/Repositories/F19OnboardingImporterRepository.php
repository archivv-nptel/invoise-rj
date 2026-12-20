<?php

declare(strict_types=1);

namespace App\Production\Batch4\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F19OnboardingImporterRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_onboarding_progress_f19';
    }

    public function featureId(): string
    {
        return 'R20-F19';
    }
}
