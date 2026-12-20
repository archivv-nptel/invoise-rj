<?php

declare(strict_types=1);

namespace App\Production\Batch3\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F14HybridSearchRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_search_sync_checkpoints_f14';
    }

    public function featureId(): string
    {
        return 'R20-F14';
    }
}
