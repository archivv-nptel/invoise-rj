<?php

declare(strict_types=1);

return [
    'id' => 'R20-F30',
    'name' => 'R34 Neural OCR & R43 Attachment Ingestion',
    'batch' => 6,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/neural-ocr',
    'alias' => '/api/v2/invoise_rj/r34-neural-ocr-r43-attachment-ingestion',
    'samplePayload' => [
                        'contract_version' => 'contracts.pdf.ops.http.v1',
                        'filename' => 'vendor-bill-2026.pdf',
                        'mime_type' => 'application/pdf',
                        'size_bytes' => 142800,
                        'pages' => [
                            [
                                'page_number' => 1,
                                'width_px' => 1000,
                                'height_px' => 1400,
                                'base_confidence' => 0.92,
                                'words' => [
                                    ['text' => 'INVOICE', 'x1' => 100, 'y1' => 80, 'x2' => 260, 'y2' => 120],
                                    ['text' => 'TOTAL', 'x1' => 100, 'y1' => 900, 'x2' => 220, 'y2' => 940],
                                ],
];
