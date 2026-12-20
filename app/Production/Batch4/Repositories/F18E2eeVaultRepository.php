<?php

declare(strict_types=1);

namespace App\Production\Batch4\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F18E2eeVaultRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_security_audit_ledger_f18';
    }

    public function featureId(): string
    {
        return 'R20-F18';
    }
}
