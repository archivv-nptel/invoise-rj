<?php

declare(strict_types=1);

namespace App\Production\Batch13\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F62 (Marketplace Split-Payments & Payout Ledger).
 */
final class F62MarketplaceSplitsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_marketplace_splits_f62';
    }

    public function featureId(): string
    {
        return 'R20-F62';
    }
}
