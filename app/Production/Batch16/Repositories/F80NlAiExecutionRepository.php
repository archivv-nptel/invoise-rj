<?php

declare(strict_types=1);

namespace App\Production\Batch16\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F80 (Autonomous Natural-Language AI Execution).
 */
final class F80NlAiExecutionRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_nl_ai_execution_f80';
    }

    public function featureId(): string
    {
        return 'R20-F80';
    }
}
