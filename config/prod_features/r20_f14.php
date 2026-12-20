<?php

declare(strict_types=1);

return [
    'id' => 'R20-F14',
    'name' => 'R24 Hybrid Lexical-Vector Search Adapter',
    'batch' => 3,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/hybrid-search',
    'alias' => '/api/v2/invoise_rj/r24-hybrid-lexical-vector-search-adapter',
    'samplePayload' => [
                        'contract_version' => 'contracts.search.hybrid.http.v1',
                        'query' => 'enterprise annual invoice',
                        'query_embedding' => [0.9, 0.1, 0.2],
                        'top_k' => 5,
                        'documents' => [
                            ['doc_id' => 'doc_1', 'tenant_id' => 'tenant_alpha', 'text' => 'Enterprise annual invoice terms', 'embedding' => [0.88, 0.12, 0.19]],
                        ],
];
