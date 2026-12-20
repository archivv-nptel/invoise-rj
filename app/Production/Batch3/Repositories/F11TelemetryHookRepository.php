<?php

declare(strict_types=1);

namespace App\Production\Batch3\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F11TelemetryHookRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_telemetry_slo_windows_f11';
    }

    public function featureId(): string
    {
        return 'R20-F11';
    }
}
