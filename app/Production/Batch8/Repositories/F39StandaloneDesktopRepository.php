<?php

declare(strict_types=1);

namespace App\Production\Batch8\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F39 (Standalone Desktop Application).
 */
final class F39StandaloneDesktopRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_desktop_sync_state_f39';
    }

    public function featureId(): string
    {
        return 'R20-F39';
    }
}
