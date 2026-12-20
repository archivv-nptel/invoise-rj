<?php

declare(strict_types=1);

namespace App\Production\Batch8\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F38 (Standalone Web Application).
 */
final class F38StandaloneWebRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_web_workspace_sessions_f38';
    }

    public function featureId(): string
    {
        return 'R20-F38';
    }
}
