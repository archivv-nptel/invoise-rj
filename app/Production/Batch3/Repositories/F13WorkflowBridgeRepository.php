<?php

declare(strict_types=1);

namespace App\Production\Batch3\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F13WorkflowBridgeRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_cloudevents_outbox_f13';
    }

    public function featureId(): string
    {
        return 'R20-F13';
    }
}
