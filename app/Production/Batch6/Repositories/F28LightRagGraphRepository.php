<?php

declare(strict_types=1);

namespace App\Production\Batch6\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F28 (R42 LightRAG Multi-Hop Context Enrichment).
 */
final class F28LightRagGraphRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_graph_sync_entities_f28';
    }

    public function featureId(): string
    {
        return 'R20-F28';
    }
}
