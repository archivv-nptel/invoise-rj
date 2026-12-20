<?php

declare(strict_types=1);

namespace App\Production\Batch11\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F53 (Virtual-IBAN & ACH Lockbox Auto-Reconciler).
 */
final class F53VirtualIbanReconcilerRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_virtual_iban_reconciler_f53';
    }

    public function featureId(): string
    {
        return 'R20-F53';
    }
}
