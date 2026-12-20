<?php

declare(strict_types=1);

namespace App\Production\Batch5\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F23EmbeddedAnalyticsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_report_schedules_f23';
    }

    public function featureId(): string
    {
        return 'R20-F23';
    }
}
