<?php

declare(strict_types=1);

namespace App\Production\Batch9\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F41 (ClickHouse SQL Billable-Metrics Engine).
 */
final class F41BillableMetricsSqlRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_clickhouse_billable_metrics_f41';
    }

    public function featureId(): string
    {
        return 'R20-F41';
    }
}
