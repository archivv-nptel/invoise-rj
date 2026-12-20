<?php

declare(strict_types=1);

namespace App\Production\Batch13\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F65 (Automated Chargeback Evidence Assembler).
 */
final class F65ChargebackEvidenceRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_chargeback_evidence_f65';
    }

    public function featureId(): string
    {
        return 'R20-F65';
    }
}
