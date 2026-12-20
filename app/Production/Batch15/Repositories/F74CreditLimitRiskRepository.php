<?php

declare(strict_types=1);

namespace App\Production\Batch15\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F74 (Credit-Limit & Net-30/60 Risk Enforcement).
 */
final class F74CreditLimitRiskRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_credit_limit_risk_f74';
    }

    public function featureId(): string
    {
        return 'R20-F74';
    }
}
