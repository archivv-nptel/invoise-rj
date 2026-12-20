<?php

declare(strict_types=1);

namespace App\Production\Batch16\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F77 (MCP Billing & AR-Intelligence Server).
 */
final class F77McpBillingServerRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_mcp_billing_server_f77';
    }

    public function featureId(): string
    {
        return 'R20-F77';
    }
}
