<?php

declare(strict_types=1);

namespace App\Production\Batch15\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F73 (Embedded White-Label Usage-Gauge Widgets).
 */
final class F73UsageGaugeWidgetsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_usage_gauge_widgets_f73';
    }

    public function featureId(): string
    {
        return 'R20-F73';
    }
}
