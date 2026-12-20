<?php

declare(strict_types=1);

namespace App\Production\Batch15\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F72 (SOX/SOC1 Immutable Billing-Override Audit).
 */
final class F72SoxOverrideAuditRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_sox_override_audit_f72';
    }

    public function featureId(): string
    {
        return 'R20-F72';
    }
}
