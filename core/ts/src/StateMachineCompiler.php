<?php

declare(strict_types=1);

namespace Core\Ts;

class StateMachineCompiler
{
    /** @var array<string, list<string>> */
    public const TRANSITIONS = [
        'QUEUED' => ['VALIDATED', 'DEGRADED_FALLBACK', 'FAILED', 'CANCELLED'],
        'VALIDATED' => ['METERING', 'CHECKPOINTED', 'DEGRADED_FALLBACK', 'FAILED', 'CANCELLED'],
        'METERING' => ['CHECKPOINTED', 'COMPLETED', 'DEGRADED_FALLBACK', 'FAILED'],
        'CHECKPOINTED' => ['METERING', 'COMPLETED', 'DEGRADED_FALLBACK', 'FAILED', 'CANCELLED'],
        'DEGRADED_FALLBACK' => ['CHECKPOINTED', 'COMPLETED', 'FAILED'],
        'COMPLETED' => [],
        'FAILED' => [],
        'CANCELLED' => [],
    ];

    private TsBillingMeteringSidecarApiSchema $schema;

    public function __construct(?TsBillingMeteringSidecarApiSchema $schema = null)
    {
        $this->schema = $schema ?? new TsBillingMeteringSidecarApiSchema();
    }

    public function canTransition(string $from, string $to): bool
    {
        if (!array_key_exists($from, self::TRANSITIONS)) {
            return false;
        }

        return in_array($to, self::TRANSITIONS[$from], true);
    }

    public function assertTransition(string $from, string $to): void
    {
        if (!$this->canTransition($from, $to)) {
            throw new DomainException(
                sprintf('Invalid state transition from "%s" to "%s".', $from, $to),
                'INVALID_STATE_TRANSITION',
                409,
                [
                    'from' => $from,
                    'to' => $to,
                    'allowed_targets' => self::TRANSITIONS[$from] ?? [],
                ]
            );
        }
    }

    /**
     * @param array<string, mixed> $dag
     * @return array{
     *     order: list<string>,
     *     node_count: int,
     *     edge_count: int,
     *     max_depth: int,
     *     entry_nodes: list<string>,
     *     terminal_nodes: list<string>,
     *     dag_hash: string
     * }
     */
    public function compileDag(array $dag): array
    {
        $nodes = $dag['nodes'] ?? null;
        if (!is_array($nodes) || $nodes === []) {
            throw new DomainException(
                'DAG must define at least one node.',
                'EMPTY_DAG',
                422
            );
        }

        if (count($nodes) > TsBillingMeteringSidecarApiSchema::MAX_DAG_NODES) {
            throw new DomainException(
                sprintf('DAG exceeds maximum node limit of %d.', TsBillingMeteringSidecarApiSchema::MAX_DAG_NODES),
                'DAG_NODE_LIMIT_EXCEEDED',
                422,
                ['max_nodes' => TsBillingMeteringSidecarApiSchema::MAX_DAG_NODES, 'actual_nodes' => count($nodes)]
            );
        }

        $edges = $dag['edges'] ?? [];
        if (!is_array($edges)) {
            throw new DomainException(
                'DAG edges must be a list.',
                'INVALID_DAG_EDGES',
                422
            );
        }

        if (count($edges) > TsBillingMeteringSidecarApiSchema::MAX_DAG_EDGES) {
            throw new DomainException(
                sprintf('DAG exceeds maximum edge limit of %d.', TsBillingMeteringSidecarApiSchema::MAX_DAG_EDGES),
                'DAG_EDGE_LIMIT_EXCEEDED',
                422,
                ['max_edges' => TsBillingMeteringSidecarApiSchema::MAX_DAG_EDGES, 'actual_edges' => count($edges)]
            );
        }

        /** @var array<string, array{id: string, type: string, config: array<string, mixed>}> $nodeMap */
        $nodeMap = [];
        /** @var array<string, int> $inDegree */
        $inDegree = [];
        /** @var array<string, int> $outDegree */
        $outDegree = [];
        /** @var array<string, list<string>> $adjacency */
        $adjacency = [];
        $seenEdges = [];

        foreach ($nodes as $index => $node) {
            if (!is_array($node)) {
                throw new DomainException(
                    sprintf('DAG node at index %d must be an object.', $index),
                    'INVALID_NODE_DEFINITION',
                    422
                );
            }

            $nodeId = $node['id'] ?? null;
            if (!is_string($nodeId) || $nodeId === '') {
                throw new DomainException(
                    sprintf('DAG node at index %d is missing a valid string id.', $index),
                    'INVALID_NODE_ID',
                    422
                );
            }

            if (array_key_exists($nodeId, $nodeMap)) {
                throw new DomainException(
                    sprintf('Duplicate DAG node id "%s".', $nodeId),
                    'DUPLICATE_NODE_ID',
                    422,
                    ['node_id' => $nodeId]
                );
            }

            $nodeType = $node['type'] ?? null;
            if (!is_string($nodeType) || !in_array($nodeType, TsBillingMeteringSidecarApiSchema::ALLOWED_NODE_TYPES, true)) {
                throw new DomainException(
                    sprintf('Invalid DAG node type "%s" for node "%s".', is_string($nodeType) ? $nodeType : '', $nodeId),
                    'INVALID_NODE_TYPE',
                    422,
                    [
                        'node_id' => $nodeId,
                        'node_type' => $nodeType,
                        'allowed_types' => TsBillingMeteringSidecarApiSchema::ALLOWED_NODE_TYPES,
                    ]
                );
            }

            $config = is_array($node['config'] ?? null) ? $node['config'] : [];

            $nodeMap[$nodeId] = [
                'id' => $nodeId,
                'type' => $nodeType,
                'config' => $config,
            ];
            $inDegree[$nodeId] = 0;
            $outDegree[$nodeId] = 0;
            $adjacency[$nodeId] = [];
        }

        /** @var list<array{from: string, to: string}> $normalizedEdges */
        $normalizedEdges = [];
        foreach ($edges as $index => $edge) {
            if (!is_array($edge)) {
                throw new DomainException(
                    sprintf('DAG edge at index %d must be an object.', $index),
                    'INVALID_EDGE_DEFINITION',
                    422
                );
            }

            $from = $edge['from'] ?? null;
            $to = $edge['to'] ?? null;
            if (!is_string($from) || $from === '' || !is_string($to) || $to === '') {
                throw new DomainException(
                    sprintf('DAG edge at index %d must specify non-empty "from" and "to" node ids.', $index),
                    'INVALID_EDGE_REFERENCE',
                    422
                );
            }

            if (!array_key_exists($from, $nodeMap) || !array_key_exists($to, $nodeMap)) {
                throw new DomainException(
                    sprintf('DAG edge references unknown node(s): "%s" -> "%s".', $from, $to),
                    'UNKNOWN_EDGE_REFERENCE',
                    422,
                    ['from' => $from, 'to' => $to]
                );
            }

            if ($from === $to) {
                throw new DomainException(
                    sprintf('Self-loop detected on DAG node "%s".', $from),
                    'SELF_LOOP_DETECTED',
                    422,
                    ['node_id' => $from]
                );
            }

            $edgeKey = $from . '->' . $to;
            if (isset($seenEdges[$edgeKey])) {
                throw new DomainException(
                    sprintf('Duplicate DAG edge detected: %s -> %s.', $from, $to),
                    'DUPLICATE_EDGE',
                    422,
                    ['from' => $from, 'to' => $to]
                );
            }
            $seenEdges[$edgeKey] = true;
            $adjacency[$from][] = $to;
            $inDegree[$to]++;
            $outDegree[$from]++;
            $normalizedEdges[] = ['from' => $from, 'to' => $to];
        }

        $nodeCount = count($nodeMap);
        if ($nodeCount > 1) {
            foreach ($nodeMap as $nodeId => $_meta) {
                if ($inDegree[$nodeId] === 0 && $outDegree[$nodeId] === 0) {
                    throw new DomainException(
                        sprintf('Isolated unreachable orphan node "%s" detected in multi-node DAG.', $nodeId),
                        'UNREACHABLE_NODE',
                        422,
                        ['node_id' => $nodeId]
                    );
                }
            }
        }

        /** @var list<string> $entryNodes */
        $entryNodes = [];
        /** @var list<string> $terminalNodes */
        $terminalNodes = [];
        /** @var array<string, int> $depth */
        $depth = [];

        foreach ($nodeMap as $nodeId => $_meta) {
            sort($adjacency[$nodeId], SORT_STRING);
            if ($inDegree[$nodeId] === 0) {
                $entryNodes[] = $nodeId;
                $depth[$nodeId] = 1;
            } else {
                $depth[$nodeId] = 0;
            }
            if ($outDegree[$nodeId] === 0) {
                $terminalNodes[] = $nodeId;
            }
        }

        sort($entryNodes, SORT_STRING);
        sort($terminalNodes, SORT_STRING);

        $queue = $entryNodes;
        /** @var list<string> $order */
        $order = [];
        $workingInDegree = $inDegree;

        while ($queue !== []) {
            $current = array_shift($queue);
            $order[] = $current;

            foreach ($adjacency[$current] as $neighbor) {
                $candidateDepth = $depth[$current] + 1;
                if ($candidateDepth > $depth[$neighbor]) {
                    $depth[$neighbor] = $candidateDepth;
                }
                $workingInDegree[$neighbor]--;
                if ($workingInDegree[$neighbor] === 0) {
                    $queue[] = $neighbor;
                    sort($queue, SORT_STRING);
                }
            }
        }

        if (count($order) !== $nodeCount) {
            throw new DomainException(
                'Cycle detected in DAG definition.',
                'CYCLE_DETECTED',
                422,
                ['resolved_nodes' => count($order), 'total_nodes' => $nodeCount]
            );
        }

        $maxDepth = 1;
        foreach ($depth as $nodeDepth) {
            if ($nodeDepth > $maxDepth) {
                $maxDepth = $nodeDepth;
            }
        }

        if ($maxDepth > TsBillingMeteringSidecarApiSchema::MAX_DAG_DEPTH) {
            throw new DomainException(
                sprintf('DAG depth %d exceeds maximum allowed depth of %d.', $maxDepth, TsBillingMeteringSidecarApiSchema::MAX_DAG_DEPTH),
                'DAG_DEPTH_EXCEEDED',
                422,
                ['max_depth' => $maxDepth, 'limit' => TsBillingMeteringSidecarApiSchema::MAX_DAG_DEPTH]
            );
        }

        ksort($nodeMap, SORT_STRING);
        usort(
            $normalizedEdges,
            static fn (array $a, array $b): int => [$a['from'], $a['to']] <=> [$b['from'], $b['to']]
        );

        $dagHash = hash('sha256', $this->schema->canonicalJson([
            'nodes' => array_values($nodeMap),
            'edges' => $normalizedEdges,
            'order' => $order,
        ]));

        return [
            'order' => $order,
            'node_count' => $nodeCount,
            'edge_count' => count($normalizedEdges),
            'max_depth' => $maxDepth,
            'entry_nodes' => $entryNodes,
            'terminal_nodes' => $terminalNodes,
            'dag_hash' => $dagHash,
        ];
    }
}
