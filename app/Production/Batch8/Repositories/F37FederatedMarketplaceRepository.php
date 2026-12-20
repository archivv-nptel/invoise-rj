<?php

declare(strict_types=1);

namespace App\Production\Batch8\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F37 (Cross-Org Federated Sharing & Data Marketplace).
 */
final class F37FederatedMarketplaceRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_ecosystem_federation_links_f37';
    }

    public function featureId(): string
    {
        return 'R20-F37';
    }
}
