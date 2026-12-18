<?php

declare(strict_types=1);

namespace Db\Storage;

use DateTimeImmutable;
use DateTimeZone;

final class PostgresObjectStorePartitioningBackupSchema
{
    public const FEATURE_ID = 'R20-F17';

    public const CONTRACT_ID = 'Core-Unique';

    public const CONTRACT_SCHEMA = 'internal.core.v1';

    public const CLOUDEVENT_SPEC_VERSION = '1.0';

    public const EVENT_TYPE = 'com.meridian.r20.postgres_object_store_partitioning_backup.v1';

    public const EVENT_SOURCE = '/invoise-rj/r20-f17';

    public const API_BASE_PATH = '/api/v2/invoise_rj/postgres-object-store-partitioning-backup';

    private const TABLE_NAME_PATTERN = '/^[a-z][a-z0-9_]{1,62}$/';

    private const MONTH_OR_DATE_PATTERN = '/^\d{4}-\d{2}(?:-\d{2})?$/';

    private const IDEMPOTENCY_KEY_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._:-]{3,127}$/';

    /**
     * @return array<string, string>
     */
    public function metadata(): array
    {
        return [
            'feature_id' => self::FEATURE_ID,
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'cloudevent_specversion' => self::CLOUDEVENT_SPEC_VERSION,
            'cloudevent_type' => self::EVENT_TYPE,
            'cloudevent_source' => self::EVENT_SOURCE,
            'api_base_path' => self::API_BASE_PATH,
        ];
    }

    public function validateIdempotencyKey(?string $idempotencyKey): string
    {
        if ($idempotencyKey === null) {
            throw DomainException::validation('Idempotency-Key header is required.', [
                'header' => 'Idempotency-Key',
            ], 'IDEMPOTENCY_KEY_REQUIRED');
        }

        $trimmed = trim($idempotencyKey);
        if ($trimmed === '' || preg_match(self::IDEMPOTENCY_KEY_PATTERN, $trimmed) !== 1) {
            throw DomainException::validation(
                'Idempotency-Key must be 4-128 alphanumeric, dot, underscore, colon, or hyphen characters.',
                ['header' => 'Idempotency-Key'],
                'INVALID_IDEMPOTENCY_KEY'
            );
        }

        return $trimmed;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{
     *     table_name: string,
     *     range_start: string,
     *     range_end: string,
     *     bucket_count: int,
     *     hash_algorithm: string,
     *     estimated_total_rows: int,
     *     bucket_uri: ?string,
     *     storage_class: ?string,
     *     pitr_retention_days: int,
     *     pitr_target_timestamp: ?string,
     *     chunks: list<array<string, mixed>>,
     *     endpoint_url: ?string,
     *     force_degraded: bool,
     *     simulate_failure: bool
     * }
     */
    public function validatePlanInput(array $input): array
    {
        $errors = [];

        $tableName = isset($input['table_name']) && is_string($input['table_name'])
            ? strtolower(trim($input['table_name']))
            : '';
        if ($tableName === '' || preg_match(self::TABLE_NAME_PATTERN, $tableName) !== 1) {
            $errors['table_name'] = 'table_name is required and must be a lowercase PostgreSQL identifier (2-63 chars).';
        }

        $rangeStart = isset($input['range_start']) && is_string($input['range_start'])
            ? trim($input['range_start'])
            : '';
        if ($rangeStart === '' || preg_match(self::MONTH_OR_DATE_PATTERN, $rangeStart) !== 1) {
            $errors['range_start'] = 'range_start is required and must be formatted as YYYY-MM or YYYY-MM-DD.';
        }

        $rangeEnd = isset($input['range_end']) && is_string($input['range_end'])
            ? trim($input['range_end'])
            : '';
        if ($rangeEnd === '' || preg_match(self::MONTH_OR_DATE_PATTERN, $rangeEnd) !== 1) {
            $errors['range_end'] = 'range_end is required and must be formatted as YYYY-MM or YYYY-MM-DD.';
        }

        $bucketCount = TenantTimePartitionPlanner::DEFAULT_HASH_BUCKETS;
        if (array_key_exists('bucket_count', $input) && $input['bucket_count'] !== null) {
            if (
                ! is_int($input['bucket_count'])
                || $input['bucket_count'] < TenantTimePartitionPlanner::MIN_HASH_BUCKETS
                || $input['bucket_count'] > TenantTimePartitionPlanner::MAX_HASH_BUCKETS
            ) {
                $errors['bucket_count'] = sprintf(
                    'bucket_count must be an integer between %d and %d.',
                    TenantTimePartitionPlanner::MIN_HASH_BUCKETS,
                    TenantTimePartitionPlanner::MAX_HASH_BUCKETS
                );
            } else {
                $bucketCount = $input['bucket_count'];
            }
        }

        $hashAlgorithm = TenantTimePartitionPlanner::HASH_SHA256;
        if (array_key_exists('hash_algorithm', $input) && $input['hash_algorithm'] !== null && $input['hash_algorithm'] !== '') {
            if (! is_string($input['hash_algorithm'])) {
                $errors['hash_algorithm'] = 'hash_algorithm must be a string (sha256 or crc32).';
            } else {
                $candidateAlgo = strtolower(trim($input['hash_algorithm']));
                if ($candidateAlgo !== TenantTimePartitionPlanner::HASH_SHA256 && $candidateAlgo !== TenantTimePartitionPlanner::HASH_CRC32) {
                    $errors['hash_algorithm'] = 'hash_algorithm must be either sha256 or crc32.';
                } else {
                    $hashAlgorithm = $candidateAlgo;
                }
            }
        }

        $estimatedTotalRows = TenantTimePartitionPlanner::TARGET_ROW_SCALE;
        if (array_key_exists('estimated_total_rows', $input) && $input['estimated_total_rows'] !== null) {
            if (! is_int($input['estimated_total_rows']) || $input['estimated_total_rows'] < 1 || $input['estimated_total_rows'] > 5_000_000_000) {
                $errors['estimated_total_rows'] = 'estimated_total_rows must be an integer between 1 and 5000000000.';
            } else {
                $estimatedTotalRows = $input['estimated_total_rows'];
            }
        }

        $bucketUri = null;
        if (array_key_exists('bucket_uri', $input) && $input['bucket_uri'] !== null && $input['bucket_uri'] !== '') {
            if (! is_string($input['bucket_uri']) || strlen(trim($input['bucket_uri'])) > 512) {
                $errors['bucket_uri'] = 'bucket_uri must be a string up to 512 characters.';
            } else {
                $bucketUri = trim($input['bucket_uri']);
            }
        }

        $storageClass = null;
        if (array_key_exists('storage_class', $input) && $input['storage_class'] !== null && $input['storage_class'] !== '') {
            if (! is_string($input['storage_class'])) {
                $errors['storage_class'] = 'storage_class must be a string.';
            } else {
                $candidateClass = strtoupper(trim($input['storage_class']));
                if (! in_array($candidateClass, ObjectStoreBackupManifest::ALLOWED_STORAGE_CLASSES, true)) {
                    $errors['storage_class'] = 'storage_class must be one of STANDARD, STANDARD_IA, or GLACIER_IR.';
                } else {
                    $storageClass = $candidateClass;
                }
            }
        }

        $pitrRetentionDays = ObjectStoreBackupManifest::DEFAULT_RETENTION_DAYS;
        if (array_key_exists('pitr_retention_days', $input) && $input['pitr_retention_days'] !== null) {
            if (
                ! is_int($input['pitr_retention_days'])
                || $input['pitr_retention_days'] < ObjectStoreBackupManifest::MIN_RETENTION_DAYS
                || $input['pitr_retention_days'] > ObjectStoreBackupManifest::MAX_RETENTION_DAYS
            ) {
                $errors['pitr_retention_days'] = sprintf(
                    'pitr_retention_days must be an integer between %d and %d.',
                    ObjectStoreBackupManifest::MIN_RETENTION_DAYS,
                    ObjectStoreBackupManifest::MAX_RETENTION_DAYS
                );
            } else {
                $pitrRetentionDays = $input['pitr_retention_days'];
            }
        }

        $pitrTargetTimestamp = null;
        if (array_key_exists('pitr_target_timestamp', $input) && $input['pitr_target_timestamp'] !== null && $input['pitr_target_timestamp'] !== '') {
            if (! is_string($input['pitr_target_timestamp']) || strlen(trim($input['pitr_target_timestamp'])) > 64) {
                $errors['pitr_target_timestamp'] = 'pitr_target_timestamp must be an ISO-8601 timestamp string.';
            } else {
                $pitrTargetTimestamp = trim($input['pitr_target_timestamp']);
            }
        }

        $chunks = [];
        if (array_key_exists('chunks', $input) && $input['chunks'] !== null) {
            if (! is_array($input['chunks']) || ! array_is_list($input['chunks'])) {
                $errors['chunks'] = 'chunks must be a JSON array of backup chunk objects.';
            } else {
                foreach ($input['chunks'] as $chunk) {
                    if (! is_array($chunk)) {
                        $errors['chunks'] = 'Every entry in chunks must be a JSON object.';
                        break;
                    }
                    /** @var array<string, mixed> $typedChunk */
                    $typedChunk = $chunk;
                    $chunks[] = $typedChunk;
                }
            }
        }

        $endpointUrl = null;
        if (array_key_exists('endpoint_url', $input) && $input['endpoint_url'] !== null && $input['endpoint_url'] !== '') {
            if (! is_string($input['endpoint_url'])) {
                $errors['endpoint_url'] = 'endpoint_url must be a valid URL string.';
            } else {
                $endpointUrl = trim($input['endpoint_url']);
                if (strlen($endpointUrl) > 2048 || filter_var($endpointUrl, FILTER_VALIDATE_URL) === false) {
                    $errors['endpoint_url'] = 'endpoint_url must be a valid URL.';
                }
            }
        }

        if ($errors !== []) {
            throw DomainException::validation('Core-Unique internal.core.v1 partition/backup payload validation failed.', [
                'contract' => self::CONTRACT_ID,
                'schema' => self::CONTRACT_SCHEMA,
                'errors' => $errors,
            ]);
        }

        return [
            'table_name' => $tableName,
            'range_start' => $rangeStart,
            'range_end' => $rangeEnd,
            'bucket_count' => $bucketCount,
            'hash_algorithm' => $hashAlgorithm,
            'estimated_total_rows' => $estimatedTotalRows,
            'bucket_uri' => $bucketUri,
            'storage_class' => $storageClass,
            'pitr_retention_days' => $pitrRetentionDays,
            'pitr_target_timestamp' => $pitrTargetTimestamp,
            'chunks' => $chunks,
            'endpoint_url' => $endpointUrl,
            'force_degraded' => isset($input['force_degraded']) && $input['force_degraded'] === true,
            'simulate_failure' => isset($input['simulate_failure']) && $input['simulate_failure'] === true,
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $eventId,
        string $tenantId,
        string $subject,
        array $data,
        string $idempotencyKey,
        ?string $time = null
    ): array {
        $timestamp = $time ?? (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');
        $dataChecksum = ChecksumChain::payloadHash($data);

        return [
            'specversion' => self::CLOUDEVENT_SPEC_VERSION,
            'id' => $eventId,
            'source' => self::EVENT_SOURCE,
            'type' => self::EVENT_TYPE,
            'datacontenttype' => 'application/json',
            'dataschema' => self::CONTRACT_SCHEMA,
            'subject' => $subject,
            'time' => $timestamp,
            'tenantid' => $tenantId,
            'idempotencykey' => $idempotencyKey,
            'contractid' => self::CONTRACT_ID,
            'datachecksum' => $dataChecksum,
            'data' => $data,
        ];
    }

    /**
     * @param array<string, mixed> $envelope
     */
    public function validateCloudEventEnvelope(array $envelope): bool
    {
        $requiredStrings = [
            'specversion',
            'id',
            'source',
            'type',
            'datacontenttype',
            'dataschema',
            'subject',
            'time',
            'tenantid',
            'idempotencykey',
            'contractid',
            'datachecksum',
        ];

        foreach ($requiredStrings as $field) {
            if (! isset($envelope[$field]) || ! is_string($envelope[$field]) || trim($envelope[$field]) === '') {
                return false;
            }
        }

        if ($envelope['specversion'] !== self::CLOUDEVENT_SPEC_VERSION) {
            return false;
        }

        if ($envelope['type'] !== self::EVENT_TYPE) {
            return false;
        }

        if ($envelope['source'] !== self::EVENT_SOURCE) {
            return false;
        }

        if ($envelope['contractid'] !== self::CONTRACT_ID || $envelope['dataschema'] !== self::CONTRACT_SCHEMA) {
            return false;
        }

        if (! isset($envelope['data']) || ! is_array($envelope['data'])) {
            return false;
        }

        /** @var array<string, mixed> $data */
        $data = $envelope['data'];
        $expectedChecksum = ChecksumChain::payloadHash($data);

        return hash_equals($expectedChecksum, $envelope['datachecksum']);
    }
}
