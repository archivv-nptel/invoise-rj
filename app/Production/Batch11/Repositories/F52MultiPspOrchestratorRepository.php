<?php

declare(strict_types=1);

namespace App\Production\Batch11\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F52 (Zero-Take-Rate Multi-PSP Orchestrator).
 */
final class F52MultiPspOrchestratorRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_multi_psp_orchestrator_f52';
    }

    public function featureId(): string
    {
        return 'R20-F52';
    }
}
