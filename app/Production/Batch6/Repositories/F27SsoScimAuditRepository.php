<?php

declare(strict_types=1);

namespace App\Production\Batch6\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F27 (SSO SAML/OIDC, SCIM & Immutable Audit Log).
 */
final class F27SsoScimAuditRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_enterprise_scim_sync_f27';
    }

    public function featureId(): string
    {
        return 'R20-F27';
    }
}
