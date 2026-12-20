<?php

declare(strict_types=1);

namespace App\Production\Batch9\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F45 (Sovereign E-Invoicing Clearance Hub).
 */
final class F45SovereignEinvoicingRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_sovereign_einvoice_clearance_f45';
    }

    public function featureId(): string
    {
        return 'R20-F45';
    }
}
