<?php

declare(strict_types=1);

namespace App\Production\Batch15\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F75 (500M+ Events/Mo Idempotent Ingest API).
 */
final class F75IdempotentIngestRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_idempotent_ingest_f75';
    }

    public function featureId(): string
    {
        return 'R20-F75';
    }
}
