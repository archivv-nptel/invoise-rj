<?php

declare(strict_types=1);

namespace App\Production\Batch10\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F48 (Real-Time Spend-Cap & Anomaly Webhooks).
 */
final class F48SpendCapWebhooksRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_spend_cap_webhooks_f48';
    }

    public function featureId(): string
    {
        return 'R20-F48';
    }
}
