<?php

declare(strict_types=1);

namespace App\Production\Batch5\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

final class F24PdfExportRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_document_export_jobs_f24';
    }

    public function featureId(): string
    {
        return 'R20-F24';
    }
}
