<?php

declare(strict_types=1);

namespace App\Production\Batch2\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F10AiRouterDlpRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_ai_routing_traces_f10';
    }

    public function featureId(): string
    {
        return 'R20-F10';
    }
}
