<?php

declare(strict_types=1);

namespace App\Production\Batch7\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F33 (Full i18n, RTL & Regional Compliance Pack).
 */
final class F33I18nComplianceRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_i18n_override_bundles_f33';
    }

    public function featureId(): string
    {
        return 'R20-F33';
    }
}
