<?php

declare(strict_types=1);

namespace App\Production\Batch4\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F16SdkV1Repository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_api_key_grants_f16';
    }

    public function featureId(): string
    {
        return 'R20-F16';
    }
}
