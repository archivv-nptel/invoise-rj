<?php

declare(strict_types=1);

namespace App\Production\Batch12\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F58 (Late-Arriving Usage Backfill & Dedup Engine).
 */
final class F58UsageBackfillDedupRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_usage_backfill_dedup_f58';
    }

    public function featureId(): string
    {
        return 'R20-F58';
    }
}
