<?php

declare(strict_types=1);

namespace App\Production\Batch13\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F64 (Plan-Migration & Grandfathering Orchestrator).
 */
final class F64PlanMigrationRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_plan_migration_f64';
    }

    public function featureId(): string
    {
        return 'R20-F64';
    }
}
