<?php

declare(strict_types=1);

namespace App\Production\Batch13\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F63 (Embedded Invoice-Financing API Bridge).
 */
final class F63InvoiceFinancingRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_invoice_financing_f63';
    }

    public function featureId(): string
    {
        return 'R20-F63';
    }
}
