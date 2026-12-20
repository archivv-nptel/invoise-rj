<?php

declare(strict_types=1);

namespace App\Production\Batch14\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F68 (Milestone, Progress & Retainer Burn-Down).
 */
final class F68RetainerBurndownRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_retainer_burndown_f68';
    }

    public function featureId(): string
    {
        return 'R20-F68';
    }
}
