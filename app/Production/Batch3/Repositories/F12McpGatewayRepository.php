<?php

declare(strict_types=1);

namespace App\Production\Batch3\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F12McpGatewayRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_mcp_tool_invocations_f12';
    }

    public function featureId(): string
    {
        return 'R20-F12';
    }
}
