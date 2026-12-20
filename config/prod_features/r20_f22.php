<?php

declare(strict_types=1);

return [
    'id' => 'R20-F22',
    'name' => 'R11 CRDT Multiplayer Co-Editing & Presence',
    'batch' => 5,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/crdt-collab',
    'alias' => '/api/v2/invoise_rj/r11-crdt-multiplayer-co-editing-presence',
    'samplePayload' => [
                        'contract_version' => 'contracts.collab.yjs.ws.v1',
                        'document_id' => 'doc_inv_template_01',
                        'base_vector_clock' => ['peer_a' => 2, 'peer_b' => 1],
                        'deltas' => [
                            ['peer_id' => 'peer_a', 'clock' => 3, 'field' => 'title', 'value' => 'Enterprise Invoice Q4'],
                            ['peer_id' => 'peer_b', 'clock' => 2, 'field' => 'currency', 'value' => 'USD'],
                        ],
];
