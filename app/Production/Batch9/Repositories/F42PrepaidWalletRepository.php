<?php

declare(strict_types=1);

namespace App\Production\Batch9\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F42 (Prepaid Credit Wallet & Auto-Top-Up Ledger).
 */
final class F42PrepaidWalletRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_prepaid_credit_wallets_f42';
    }

    public function featureId(): string
    {
        return 'R20-F42';
    }
}
