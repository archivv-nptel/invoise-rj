<?php

declare(strict_types=1);

namespace App\Production\Batch5\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F22CrdtCollabRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_collab_crdt_snapshots_f22';
    }

    public function featureId(): string
    {
        return 'R20-F22';
    }
}
