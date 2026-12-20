<?php

declare(strict_types=1);

namespace App\Production\Batch7\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F35 (Self-Optimizing Autonomous Domain Agent v2).
 */
final class F35AutonomousAgentRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_autonomous_agent_runs_f35';
    }

    public function featureId(): string
    {
        return 'R20-F35';
    }
}
