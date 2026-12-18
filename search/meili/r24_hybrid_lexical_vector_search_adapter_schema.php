<?php

declare(strict_types=1);

namespace Search\Meili;

use DateTimeImmutable;
use DateTimeZone;

final class R24HybridLexicalVectorSearchAdapterSchema
{
    public const CONTRACT_ID = 'OWN-07';
    public const CONTRACT_SCHEMA = 'contracts.search.hybrid.http.v1';
    public const CLOUDEVENT_SPECVERSION = '1.0';
    public const CLOUDEVENT_TYPE = 'com.meridian.r20.r24_hybrid_lexical_vector_search_adapter.v1';
    public const CLOUDEVENT_SOURCE = '/invoise-rj/r20-f14';
    public const API_BASE_PATH = '/api/v2/invoise_rj/r24-hybrid-lexical-vector-search-adapter';

    /**
     * Validates and normalizes an OWN-07 hybrid search query payload.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateQueryPayload(array $payload): array
    {
        $query = is_string($payload['query'] ?? null) ? trim($payload['query']) : '';
        if ($query === '' || strlen($query) > 1024) {
            throw DomainException::validation('Field query is required and must be 1..1024 characters.', [
                'field' => 'query',
            ]);
        }

        $indexName = is_string($payload['index_name'] ?? null) && trim($payload['index_name']) !== ''
            ? trim($payload['index_name'])
            : 'invoices';
        if (strlen($indexName) > 128 || preg_match('/^[a-zA-Z0-9._-]+$/', $indexName) !== 1) {
            throw DomainException::validation('Field index_name must be 1..128 alphanumeric, dot, underscore, or hyphen characters.', [
                'field' => 'index_name',
            ]);
        }

        $topK = 10;
        if (array_key_exists('top_k', $payload) && $payload['top_k'] !== null) {
            if (!is_int($payload['top_k']) && !is_numeric($payload['top_k'])) {
                throw DomainException::validation('Field top_k must be an integer between 1 and 100.', [
                    'field' => 'top_k',
                ]);
            }
            $topK = (int) $payload['top_k'];
            if ($topK < 1 || $topK > 100) {
                throw DomainException::validation('Field top_k must be between 1 and 100.', [
                    'field' => 'top_k',
                ]);
            }
        }

        $rrfK = HybridRrfRanker::DEFAULT_RRF_K;
        if (array_key_exists('rrf_k', $payload) && $payload['rrf_k'] !== null) {
            if (!is_int($payload['rrf_k']) && !is_numeric($payload['rrf_k'])) {
                throw DomainException::validation('Field rrf_k must be an integer between 1 and 1000.', [
                    'field' => 'rrf_k',
                ]);
            }
            $rrfK = (int) $payload['rrf_k'];
            if ($rrfK < 1 || $rrfK > 1000) {
                throw DomainException::validation('Field rrf_k must be between 1 and 1000.', [
                    'field' => 'rrf_k',
                ]);
            }
        }

        $queryVector = null;
        if (array_key_exists('query_vector', $payload) && $payload['query_vector'] !== null) {
            $queryVector = $this->validateFloatVector($payload['query_vector'], 'query_vector');
        }

        $rawDocuments = $payload['documents'] ?? null;
        if (!is_array($rawDocuments) || $rawDocuments === [] || !array_is_list($rawDocuments)) {
            throw DomainException::validation('Field documents must be a non-empty list of document objects.', [
                'field' => 'documents',
            ]);
        }

        $normalizedDocuments = [];
        foreach ($rawDocuments as $index => $doc) {
            if (!is_array($doc)) {
                throw DomainException::validation('Each document entry must be an object.', [
                    'field' => 'documents.' . $index,
                ]);
            }

            $docId = is_string($doc['id'] ?? null) ? trim($doc['id']) : '';
            if ($docId === '' || strlen($docId) > 128) {
                throw DomainException::validation('Each document requires a non-empty string id (1..128 chars).', [
                    'field' => 'documents.' . $index . '.id',
                ]);
            }

            $text = is_string($doc['text'] ?? null) ? trim($doc['text']) : '';
            $title = is_string($doc['title'] ?? null) ? trim($doc['title']) : '';
            $content = is_string($doc['content'] ?? null) ? trim($doc['content']) : '';

            if ($text === '' && $title === '' && $content === '') {
                throw DomainException::validation('Each document requires at least one non-empty text, title, or content field.', [
                    'field' => 'documents.' . $index,
                ]);
            }

            $normalizedDoc = [
                'id' => $docId,
                'text' => $text !== '' ? $text : trim($title . ' ' . $content),
            ];

            if ($title !== '') {
                $normalizedDoc['title'] = $title;
            }
            if ($content !== '') {
                $normalizedDoc['content'] = $content;
            }
            if (is_string($doc['tenant_id'] ?? null) && trim($doc['tenant_id']) !== '') {
                $normalizedDoc['tenant_id'] = trim($doc['tenant_id']);
            }
            if (array_key_exists('vector', $doc) && $doc['vector'] !== null) {
                $normalizedDoc['vector'] = $this->validateFloatVector($doc['vector'], 'documents.' . $index . '.vector');
            }
            if (isset($doc['metadata']) && is_array($doc['metadata'])) {
                $normalizedDoc['metadata'] = $doc['metadata'];
            }

            $normalizedDocuments[] = $normalizedDoc;
        }

        $filters = [];
        if (isset($payload['filters']) && is_array($payload['filters'])) {
            $filters = $payload['filters'];
        }

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'index_name' => $indexName,
            'query' => $query,
            'query_vector' => $queryVector,
            'top_k' => $topK,
            'rrf_k' => $rrfK,
            'documents' => $normalizedDocuments,
            'filters' => $filters,
        ];
    }

    /**
     * Validates a sync checkpoint payload.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateCheckpointPayload(array $payload): array
    {
        $indexName = is_string($payload['index_name'] ?? null) ? trim($payload['index_name']) : '';
        if ($indexName === '' || strlen($indexName) > 128 || preg_match('/^[a-zA-Z0-9._-]+$/', $indexName) !== 1) {
            throw DomainException::validation('Field index_name is required and must be 1..128 safe characters.', [
                'field' => 'index_name',
            ]);
        }

        $cursor = is_string($payload['cursor'] ?? null) ? trim($payload['cursor']) : '';
        if ($cursor === '' || strlen($cursor) > 256) {
            throw DomainException::validation('Field cursor is required and must be 1..256 characters.', [
                'field' => 'cursor',
            ]);
        }

        $indexedCount = 0;
        if (array_key_exists('indexed_documents', $payload)) {
            if (!is_numeric($payload['indexed_documents']) || (int) $payload['indexed_documents'] < 0) {
                throw DomainException::validation('Field indexed_documents must be a non-negative integer.', [
                    'field' => 'indexed_documents',
                ]);
            }
            $indexedCount = (int) $payload['indexed_documents'];
        }

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'index_name' => $indexName,
            'cursor' => $cursor,
            'indexed_documents' => $indexedCount,
        ];
    }

    /**
     * Builds a CloudEvents 1.0 envelope for R20-F14 (OWN-07).
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $recordId,
        string $tenantId,
        array $data,
        string $auditChecksum,
        ?string $timestamp = null
    ): array {
        $time = $timestamp ?? (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);

        return [
            'specversion' => self::CLOUDEVENT_SPECVERSION,
            'id' => $recordId,
            'source' => self::CLOUDEVENT_SOURCE,
            'type' => self::CLOUDEVENT_TYPE,
            'datacontenttype' => 'application/json',
            'subject' => 'tenant/' . $tenantId . '/search/' . $recordId,
            'time' => $time,
            'contractid' => self::CONTRACT_ID,
            'contractschema' => self::CONTRACT_SCHEMA,
            'tenantid' => $tenantId,
            'auditchecksum' => $auditChecksum,
            'data' => $data,
        ];
    }

    /**
     * Validates a CloudEvents 1.0 envelope against R20-F14 OWN-07 contract requirements.
     *
     * @param array<string, mixed> $event
     */
    public function validateCloudEvent(array $event): bool
    {
        if (($event['specversion'] ?? null) !== self::CLOUDEVENT_SPECVERSION) {
            return false;
        }
        if (($event['type'] ?? null) !== self::CLOUDEVENT_TYPE) {
            return false;
        }
        if (($event['source'] ?? null) !== self::CLOUDEVENT_SOURCE) {
            return false;
        }
        if (($event['datacontenttype'] ?? null) !== 'application/json') {
            return false;
        }
        if (($event['contractid'] ?? null) !== self::CONTRACT_ID) {
            return false;
        }
        if (($event['contractschema'] ?? null) !== self::CONTRACT_SCHEMA) {
            return false;
        }

        foreach (['id', 'subject', 'time', 'tenantid', 'auditchecksum'] as $requiredString) {
            if (!is_string($event[$requiredString] ?? null) || trim($event[$requiredString]) === '') {
                return false;
            }
        }

        if (strlen((string) $event['auditchecksum']) !== 64) {
            return false;
        }

        return isset($event['data']) && is_array($event['data']);
    }

    /**
     * @param mixed $rawVector
     * @return list<float>
     */
    private function validateFloatVector(mixed $rawVector, string $field): array
    {
        if (!is_array($rawVector) || $rawVector === [] || !array_is_list($rawVector)) {
            throw DomainException::validation('Vector field must be a non-empty list of finite numbers.', [
                'field' => $field,
            ]);
        }

        if (count($rawVector) > 2048) {
            throw DomainException::validation('Vector dimensions exceed maximum supported length of 2048.', [
                'field' => $field,
            ]);
        }

        $floats = [];
        foreach ($rawVector as $value) {
            if (!is_numeric($value)) {
                throw DomainException::validation('Vector elements must be numeric.', [
                    'field' => $field,
                ]);
            }
            $floatVal = (float) $value;
            if (!is_finite($floatVal)) {
                throw DomainException::validation('Vector elements must be finite numbers.', [
                    'field' => $field,
                ]);
            }
            $floats[] = $floatVal;
        }

        return $floats;
    }
}
