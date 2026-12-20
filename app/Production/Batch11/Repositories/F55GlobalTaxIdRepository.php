<?php

declare(strict_types=1);

namespace App\Production\Batch11\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F55 (Global Tax-ID, VIES/GSTIN & Reverse-Charge).
 */
final class F55GlobalTaxIdRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_global_tax_id_vies_f55';
    }

    public function featureId(): string
    {
        return 'R20-F55';
    }
}
