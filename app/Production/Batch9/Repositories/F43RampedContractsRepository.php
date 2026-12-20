<?php

declare(strict_types=1);

namespace App\Production\Batch9\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F43 (Multi-Year Ramped B2B Contracts & Co-Term).
 */
final class F43RampedContractsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_ramped_b2b_contracts_f43';
    }

    public function featureId(): string
    {
        return 'R20-F43';
    }
}
