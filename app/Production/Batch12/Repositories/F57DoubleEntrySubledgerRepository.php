<?php

declare(strict_types=1);

namespace App\Production\Batch12\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F57 (Double-Entry Sub-Ledger & GL Journal Sync).
 */
final class F57DoubleEntrySubledgerRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_double_entry_subledger_f57';
    }

    public function featureId(): string
    {
        return 'R20-F57';
    }
}
