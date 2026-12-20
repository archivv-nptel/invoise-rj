<?php

declare(strict_types=1);

namespace Core\Ts;

class TsBillingMeteringSidecarApiSchema
{
    public const SCHEMA_VERSION = 'internal.core.v1';
    public const EVENT_TYPE = 'com.meridian.r20.ts_billing_metering_sidecar_api.v1';
    public const EVENT_SOURCE = '/invoise_rj/core/ts/r20-f01';
    public const OWNER = 'R20';
    public const FEATURE_ID = 'R20-F01';
    public const MAX_DAG_NODES = 64;
    public const MAX_DAG_EDGES = 128;
    public const MAX_DAG_DEPTH = 16;
    public const MAX_METERING_EVENTS = 500;

    /** @var list<string> */
    public const ALLOWED_NODE_TYPES = [
        'meter_ingest',
        'usage_aggregate',
        'rate_evaluate',
        'tax_estimate',
        'invoice_emit',
        'checkpoint',
        'sidecar_dispatch',
    ];

    /** @var list<string> */
    public const ALLOWED_STATUSES = [
        'QUEUED',
        'VALIDATED',
        'METERING',
        'CHECKPOINTED',
        'COMPLETED',
        'DEGRADED_FALLBACK',
        'FAILED',
        'CANCELLED',
    ];

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     valid: bool,
     *     errors: list<array{field: string, message: string}>,
     *     normalized: array<string, mixed>
     * }
     */
    public function validateExecutePayload(array $payload): array
    {
        /** @var list<array{field: string, message: string}> $errors */
        $errors = [];

        $schemaVersion = $payload['schema_version'] ?? null;
        if (!is_string($schemaVersion) || $schemaVersion !== self::SCHEMA_VERSION) {
            $errors[] = [
                'field' => 'schema_version',
                'message' => sprintf('schema_version must equal "%s".', self::SCHEMA_VERSION),
            ];
        }

        $billingPeriod = $payload['billing_period'] ?? null;
        if (!is_string($billingPeriod) || preg_match('/^\d{4}-(0[1-9]|1[0-2])$/', $billingPeriod) !== 1) {
            $errors[] = [
                'field' => 'billing_period',
                'message' => 'billing_period must be a non-empty string matching YYYY-MM.',
            ];
        }

        $currency = $payload['currency'] ?? null;
        if (!is_string($currency) || preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            $errors[] = [
                'field' => 'currency',
                'message' => 'currency must be a 3-letter uppercase ISO 4217 code.',
            ];
        }

        $normalizedEvents = [];
        $meteringEvents = $payload['metering_events'] ?? null;
        if (!is_array($meteringEvents) || $meteringEvents === []) {
            $errors[] = [
                'field' => 'metering_events',
                'message' => 'metering_events must be a non-empty list.',
            ];
        } elseif (count($meteringEvents) > self::MAX_METERING_EVENTS) {
            $errors[] = [
                'field' => 'metering_events',
                'message' => sprintf('metering_events cannot exceed %d items.', self::MAX_METERING_EVENTS),
            ];
        } else {
            $eventIndex = 0;
            foreach ($meteringEvents as $event) {
                $prefix = 'metering_events.' . $eventIndex;
                if (!is_array($event)) {
                    $errors[] = [
                        'field' => $prefix,
                        'message' => 'Each metering event must be an object.',
                    ];
                    $eventIndex++;
                    continue;
                }

                $eventId = $event['event_id'] ?? null;
                if (!is_string($eventId) || $eventId === '' || strlen($eventId) > 128) {
                    $errors[] = [
                        'field' => $prefix . '.event_id',
                        'message' => 'event_id must be a non-empty string of at most 128 characters.',
                    ];
                }

                $metricKey = $event['metric_key'] ?? null;
                if (!is_string($metricKey) || $metricKey === '' || strlen($metricKey) > 128) {
                    $errors[] = [
                        'field' => $prefix . '.metric_key',
                        'message' => 'metric_key must be a non-empty string of at most 128 characters.',
                    ];
                }

                $quantity = $event['quantity'] ?? null;
                if (
                    (!is_int($quantity) && !is_float($quantity))
                    || !is_finite((float) $quantity)
                    || $quantity < 0
                ) {
                    $errors[] = [
                        'field' => $prefix . '.quantity',
                        'message' => 'quantity must be a finite number greater than or equal to 0.',
                    ];
                }

                $unitPriceMinor = $event['unit_price_minor'] ?? null;
                if (!is_int($unitPriceMinor) || $unitPriceMinor < 0) {
                    $errors[] = [
                        'field' => $prefix . '.unit_price_minor',
                        'message' => 'unit_price_minor must be an integer greater than or equal to 0.',
                    ];
                }

                $taxRateBps = 0;
                if (array_key_exists('tax_rate_bps', $event) && $event['tax_rate_bps'] !== null) {
                    if (!is_int($event['tax_rate_bps']) || $event['tax_rate_bps'] < 0 || $event['tax_rate_bps'] > 10000) {
                        $errors[] = [
                            'field' => $prefix . '.tax_rate_bps',
                            'message' => 'tax_rate_bps must be an integer between 0 and 10000.',
                        ];
                    } else {
                        $taxRateBps = $event['tax_rate_bps'];
                    }
                }

                $recordedAt = null;
                if (array_key_exists('recorded_at', $event) && $event['recorded_at'] !== null) {
                    if (
                        !is_string($event['recorded_at'])
                        || preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/', $event['recorded_at']) !== 1
                    ) {
                        $errors[] = [
                            'field' => $prefix . '.recorded_at',
                            'message' => 'recorded_at must be a valid ISO-8601 date-time string.',
                        ];
                    } else {
                        $recordedAt = $event['recorded_at'];
                    }
                }

                $normalizedEvent = [
                    'event_id' => is_string($eventId) ? $eventId : '',
                    'metric_key' => is_string($metricKey) ? $metricKey : '',
                    'quantity' => (is_int($quantity) || is_float($quantity)) ? $quantity : 0,
                    'unit_price_minor' => is_int($unitPriceMinor) ? $unitPriceMinor : 0,
                    'tax_rate_bps' => $taxRateBps,
                ];
                if ($recordedAt !== null) {
                    $normalizedEvent['recorded_at'] = $recordedAt;
                }
                $normalizedEvents[] = $normalizedEvent;
                $eventIndex++;
            }
        }

        $normalizedDag = $this->defaultDag();
        if (array_key_exists('dag', $payload) && $payload['dag'] !== null) {
            if (!is_array($payload['dag'])) {
                $errors[] = [
                    'field' => 'dag',
                    'message' => 'dag must be an object containing nodes and edges.',
                ];
            } else {
                $dagNodes = $payload['dag']['nodes'] ?? null;
                $dagEdges = $payload['dag']['edges'] ?? null;

                $normalizedNodes = [];
                if (!is_array($dagNodes)) {
                    $errors[] = [
                        'field' => 'dag.nodes',
                        'message' => 'dag.nodes must be a list of node definitions.',
                    ];
                } else {
                    $nodeIndex = 0;
                    foreach ($dagNodes as $node) {
                        $prefix = 'dag.nodes.' . $nodeIndex;
                        if (!is_array($node)) {
                            $errors[] = [
                                'field' => $prefix,
                                'message' => 'Each DAG node must be an object.',
                            ];
                            $nodeIndex++;
                            continue;
                        }
                        $nodeId = $node['id'] ?? null;
                        if (!is_string($nodeId) || $nodeId === '') {
                            $errors[] = [
                                'field' => $prefix . '.id',
                                'message' => 'DAG node id must be a non-empty string.',
                            ];
                        }
                        $nodeType = $node['type'] ?? null;
                        if (!is_string($nodeType) || $nodeType === '') {
                            $errors[] = [
                                'field' => $prefix . '.type',
                                'message' => 'DAG node type must be a non-empty string.',
                            ];
                        }
                        $nodeConfig = [];
                        if (array_key_exists('config', $node) && $node['config'] !== null) {
                            if (!is_array($node['config'])) {
                                $errors[] = [
                                    'field' => $prefix . '.config',
                                    'message' => 'DAG node config must be an object/array.',
                                ];
                            } else {
                                $nodeConfig = $node['config'];
                            }
                        }

                        $normalizedNodes[] = [
                            'id' => is_string($nodeId) ? $nodeId : '',
                            'type' => is_string($nodeType) ? $nodeType : '',
                            'config' => $nodeConfig,
                        ];
                        $nodeIndex++;
                    }
                }

                $normalizedEdges = [];
                if (!is_array($dagEdges)) {
                    $errors[] = [
                        'field' => 'dag.edges',
                        'message' => 'dag.edges must be a list of edge definitions.',
                    ];
                } else {
                    $edgeIndex = 0;
                    foreach ($dagEdges as $edge) {
                        $prefix = 'dag.edges.' . $edgeIndex;
                        if (!is_array($edge)) {
                            $errors[] = [
                                'field' => $prefix,
                                'message' => 'Each DAG edge must be an object.',
                            ];
                            $edgeIndex++;
                            continue;
                        }
                        $from = $edge['from'] ?? null;
                        if (!is_string($from) || $from === '') {
                            $errors[] = [
                                'field' => $prefix . '.from',
                                'message' => 'DAG edge from must be a non-empty string.',
                            ];
                        }
                        $to = $edge['to'] ?? null;
                        if (!is_string($to) || $to === '') {
                            $errors[] = [
                                'field' => $prefix . '.to',
                                'message' => 'DAG edge to must be a non-empty string.',
                            ];
                        }

                        $normalizedEdges[] = [
                            'from' => is_string($from) ? $from : '',
                            'to' => is_string($to) ? $to : '',
                        ];
                        $edgeIndex++;
                    }
                }

                $normalizedDag = [
                    'nodes' => $normalizedNodes,
                    'edges' => $normalizedEdges,
                ];
            }
        }

        $normalizedMetadata = [];
        if (array_key_exists('metadata', $payload) && $payload['metadata'] !== null) {
            if (!is_array($payload['metadata'])) {
                $errors[] = [
                    'field' => 'metadata',
                    'message' => 'metadata must be an associative array.',
                ];
            } elseif (count($payload['metadata']) > 32) {
                $errors[] = [
                    'field' => 'metadata',
                    'message' => 'metadata cannot exceed 32 keys.',
                ];
            } else {
                foreach ($payload['metadata'] as $metaKey => $metaVal) {
                    if (!is_string($metaKey) || $metaKey === '') {
                        $errors[] = [
                            'field' => 'metadata',
                            'message' => 'metadata keys must be non-empty strings.',
                        ];
                        continue;
                    }
                    if (!is_scalar($metaVal) && !is_array($metaVal) && $metaVal !== null) {
                        $errors[] = [
                            'field' => 'metadata.' . $metaKey,
                            'message' => 'metadata values must be scalar, array, or null.',
                        ];
                        continue;
                    }
                    $normalizedMetadata[$metaKey] = $metaVal;
                }
            }
        }

        if ($errors !== []) {
            return [
                'valid' => false,
                'errors' => $errors,
                'normalized' => [],
            ];
        }

        return [
            'valid' => true,
            'errors' => [],
            'normalized' => [
                'schema_version' => self::SCHEMA_VERSION,
                'billing_period' => (string) $billingPeriod,
                'currency' => (string) $currency,
                'metering_events' => $normalizedEvents,
                'dag' => $normalizedDag,
                'metadata' => $normalizedMetadata,
            ],
        ];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{
     *     valid: bool,
     *     errors: list<array{field: string, message: string}>,
     *     normalized: array<string, mixed>
     * }
     */
    public function validateTransitionPayload(array $payload): array
    {
        /** @var list<array{field: string, message: string}> $errors */
        $errors = [];

        $schemaVersion = $payload['schema_version'] ?? null;
        if (!is_string($schemaVersion) || $schemaVersion !== self::SCHEMA_VERSION) {
            $errors[] = [
                'field' => 'schema_version',
                'message' => sprintf('schema_version must equal "%s".', self::SCHEMA_VERSION),
            ];
        }

        $targetStatus = $payload['target_status'] ?? null;
        if (!is_string($targetStatus) || !in_array($targetStatus, self::ALLOWED_STATUSES, true)) {
            $errors[] = [
                'field' => 'target_status',
                'message' => 'target_status must be one of: ' . implode(', ', self::ALLOWED_STATUSES) . '.',
            ];
        }

        $checkpointNote = null;
        if (array_key_exists('checkpoint_note', $payload) && $payload['checkpoint_note'] !== null) {
            if (!is_string($payload['checkpoint_note']) || strlen($payload['checkpoint_note']) > 500) {
                $errors[] = [
                    'field' => 'checkpoint_note',
                    'message' => 'checkpoint_note must be a string of at most 500 characters.',
                ];
            } else {
                $checkpointNote = $payload['checkpoint_note'];
            }
        }

        $meteringDelta = [];
        if (array_key_exists('metering_delta', $payload) && $payload['metering_delta'] !== null) {
            if (!is_array($payload['metering_delta'])) {
                $errors[] = [
                    'field' => 'metering_delta',
                    'message' => 'metering_delta must be an array/object.',
                ];
            } else {
                $meteringDelta = $payload['metering_delta'];
            }
        }

        if ($errors !== []) {
            return [
                'valid' => false,
                'errors' => $errors,
                'normalized' => [],
            ];
        }

        $normalized = [
            'schema_version' => self::SCHEMA_VERSION,
            'target_status' => (string) $targetStatus,
            'metering_delta' => $meteringDelta,
        ];
        if ($checkpointNote !== null) {
            $normalized['checkpoint_note'] = $checkpointNote;
        }

        return [
            'valid' => true,
            'errors' => [],
            'normalized' => $normalized,
        ];
    }

    /**
     * @param array<mixed> $data
     */
    public function canonicalJson(array $data): string
    {
        $sorted = $this->canonicalizeArray($data);

        return json_encode($sorted, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<string, mixed> $normalizedPayload
     */
    public function requestFingerprint(array $normalizedPayload): string
    {
        return hash('sha256', $this->canonicalJson($normalizedPayload));
    }

    /**
     * @param array<string, mixed> $data
     * @return array{
     *     specversion: string,
     *     type: string,
     *     source: string,
     *     id: string,
     *     time: string,
     *     datacontenttype: string,
     *     subject: string,
     *     tenantid: string,
     *     correlationid: string,
     *     schemaversion: string,
     *     data: array{
     *         execution_id: string,
     *         tenant_id: string,
     *         status: string,
     *         audit_checksum: string,
     *         sequence: int,
     *         degraded_fallback_used: bool,
     *         payload: array<string, mixed>
     *     }
     * }
     */
    public function buildEventEnvelope(
        string $executionId,
        string $tenantId,
        string $status,
        string $auditChecksum,
        string $correlationId,
        array $data,
        int $sequence = 1,
        bool $degradedFallback = false
    ): array {
        $eventId = 'evt_' . substr(hash('sha256', $executionId . ':' . (string) $sequence . ':' . $auditChecksum), 0, 32);
        $now = (new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->format(\DateTimeInterface::ATOM);

        return [
            'specversion' => '1.0',
            'type' => self::EVENT_TYPE,
            'source' => self::EVENT_SOURCE,
            'id' => $eventId,
            'time' => $now,
            'datacontenttype' => 'application/json',
            'subject' => $executionId,
            'tenantid' => $tenantId,
            'correlationid' => $correlationId,
            'schemaversion' => self::SCHEMA_VERSION,
            'data' => [
                'execution_id' => $executionId,
                'tenant_id' => $tenantId,
                'status' => $status,
                'audit_checksum' => $auditChecksum,
                'sequence' => $sequence,
                'degraded_fallback_used' => $degradedFallback,
                'payload' => $data,
            ],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function loadJsonSchema(): array
    {
        $schemaPath = __DIR__ . '/ts_billing_metering_sidecar_api_schema.json';
        $raw = file_get_contents($schemaPath);
        if ($raw === false) {
            throw new DomainException(
                'Unable to read JSON schema definition file.',
                'SCHEMA_LOAD_FAILED',
                500
            );
        }

        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new DomainException(
                'Decoded JSON schema root must be an object.',
                'SCHEMA_INVALID_ROOT',
                500
            );
        }

        return $decoded;
    }

    /**
     * @return array{
     *     nodes: list<array{id: string, type: string, config: array<string, mixed>}>,
     *     edges: list<array{from: string, to: string}>
     * }
     */
    private function defaultDag(): array
    {
        return [
            'nodes' => [
                ['id' => 'ingest', 'type' => 'meter_ingest', 'config' => []],
                ['id' => 'aggregate', 'type' => 'usage_aggregate', 'config' => []],
                ['id' => 'rate', 'type' => 'rate_evaluate', 'config' => []],
                ['id' => 'checkpoint', 'type' => 'checkpoint', 'config' => []],
            ],
            'edges' => [
                ['from' => 'ingest', 'to' => 'aggregate'],
                ['from' => 'aggregate', 'to' => 'rate'],
                ['from' => 'rate', 'to' => 'checkpoint'],
            ],
        ];
    }

    /**
     * @param array<mixed> $value
     * @return array<mixed>
     */
    private function canonicalizeArray(array $value): array
    {
        if ($value === []) {
            return [];
        }

        if (array_is_list($value)) {
            $result = [];
            foreach ($value as $item) {
                $result[] = is_array($item) ? $this->canonicalizeArray($item) : $item;
            }

            return $result;
        }

        ksort($value, SORT_STRING);
        $result = [];
        foreach ($value as $key => $item) {
            $result[$key] = is_array($item) ? $this->canonicalizeArray($item) : $item;
        }

        return $result;
    }
}
