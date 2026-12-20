<?php

declare(strict_types=1);

namespace App\Production\Batch14\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F69 (Enterprise AP-Portal Submission — Ariba/Coupa).
 */
final class F69ApPortalSubmissionRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_ap_portal_submission_f69';
    }

    public function featureId(): string
    {
        return 'R20-F69';
    }
}
