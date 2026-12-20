<?php

declare(strict_types=1);

namespace App\Production\Batch6\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F30 (R34 Neural OCR & R43 Attachment Ingestion).
 */
final class F30NeuralOcrRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_ocr_extraction_jobs_f30';
    }

    public function featureId(): string
    {
        return 'R20-F30';
    }
}
