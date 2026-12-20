<?php

declare(strict_types=1);

namespace App\Production\Batch7\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F32 (Sandboxed Plugin & Marketplace Hook Runtime).
 */
final class F32PluginRuntimeRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_installed_extensions_f32';
    }

    public function featureId(): string
    {
        return 'R20-F32';
    }
}
