<?php

declare(strict_types=1);

return [
    'id' => 'R20-F28',
    'name' => 'R42 LightRAG Multi-Hop Context Enrichment',
    'batch' => 6,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/lightrag-graph',
    'alias' => '/api/v2/invoise_rj/r42-lightrag-multi-hop-context-enrichment',
    'samplePayload' => [
                        'contract_version' => 'contracts.rag.graph.http.v1',
                        'query' => 'enterprise invoice payment terms',
                        'max_hops' => 2,
                        'enforce_dag' => true,
                        'entities' => [
                            ['id' => 'e1', 'type' => 'invoice', 'label' => 'Enterprise Invoice', 'text' => 'Net 30 payment terms'],
                            ['id' => 'e2', 'type' => 'contract', 'label' => 'MSA 2026', 'text' => 'Annual billing schedule'],
                            ['id' => 'e3', 'type' => 'account', 'label' => 'Acme Corp', 'text' => 'Tier 1 enterprise customer'],
                        ],
];
