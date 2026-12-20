<?php

declare(strict_types=1);

namespace App\Production\Batch11\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F54 (Enterprise Client PO & Dispute Portal).
 */
final class F54ClientPoDisputePortalRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_client_po_dispute_portal_f54';
    }

    public function featureId(): string
    {
        return 'R20-F54';
    }
}
