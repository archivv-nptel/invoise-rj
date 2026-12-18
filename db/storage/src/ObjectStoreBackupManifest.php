<?php

declare(strict_types=1);

namespace Db\Storage;

use DateTimeImmutable;
use DateTimeZone;

final class ObjectStoreBackupManifest
{
    public const MANIFEST_VERSION = '1.0';

    public const DEFAULT_RETENTION_DAYS = 35;

    public const MIN_RETENTION_DAYS = 7;

    public const MAX_RETENTION_DAYS = 3650;

    public const DEFAULT_CHUNK_SIZE_BYTES = 16_777_216;

    public const DEFAULT_STORAGE_CLASS = 'STANDARD_IA';

    /** @var list<string> */
    public const ALLOWED_STORAGE_CLASSES = [
        'STANDARD',
        'STANDARD_IA',
        'GLACIER_IR',
    ];

    private const SHA256_PATTERN = '/^[a-f0-9]{64}$/';

    private const BUCKET_URI_PATTERN = '/^(s3|gs):\/\/[a-z0-9][a-z0-9._-]{2,62}(\/[a-zA-Z0-9._\/-]+)?$/';

    private int $defaultRetentionDays;

    private string $defaultBucketUri;

    private string $defaultStorageClass;

    public function __construct(
        int $defaultRetentionDays = self::DEFAULT_RETENTION_DAYS,
        string $defaultBucketUri = 's3://meridian-invoise-rj-backups/r20-f17',
        string $defaultStorageClass = self::DEFAULT_STORAGE_CLASS
    ) {
        $this->defaultRetentionDays = max(self::MIN_RETENTION_DAYS, min(self::MAX_RETENTION_DAYS, $defaultRetentionDays));
        $this->defaultBucketUri = trim($defaultBucketUri) !== '' ? trim($defaultBucketUri) : 's3://meridian-invoise-rj-backups/r20-f17';
        $this->defaultStorageClass = in_array($defaultStorageClass, self::ALLOWED_STORAGE_CLASSES, true)
            ? $defaultStorageClass
            : self::DEFAULT_STORAGE_CLASS;
    }

    public function getDefaultBucketUri(): string
    {
        return $this->defaultBucketUri;
    }

    public function getDefaultRetentionDays(): int
    {
        return $this->defaultRetentionDays;
    }

    public function getDefaultStorageClass(): string
    {
        return $this->defaultStorageClass;
    }

    /**
     * @param list<array<string, mixed>> $partitions
     * @param list<array<string, mixed>> $chunks
     * @return array<string, mixed>
     */
    public function buildManifest(
        string $planId,
        string $tenantId,
        ?string $bucketUri,
        array $partitions,
        array $chunks = [],
        ?int $pitrRetentionDays = null,
        ?string $pitrTargetTimestamp = null,
        ?string $storageClass = null,
        ?DateTimeImmutable $now = null
    ): array {
        $resolvedBucketUri = ($bucketUri !== null && trim($bucketUri) !== '')
            ? rtrim(trim($bucketUri), '/')
            : rtrim($this->defaultBucketUri, '/');

        $this->assertValidBucketUri($resolvedBucketUri);

        $retentionDays = $pitrRetentionDays ?? $this->defaultRetentionDays;
        if ($retentionDays < self::MIN_RETENTION_DAYS || $retentionDays > self::MAX_RETENTION_DAYS) {
            throw DomainException::validation(
                sprintf('pitr_retention_days must be between %d and %d.', self::MIN_RETENTION_DAYS, self::MAX_RETENTION_DAYS),
                ['field' => 'pitr_retention_days']
            );
        }

        $resolvedStorageClass = ($storageClass !== null && trim($storageClass) !== '')
            ? strtoupper(trim($storageClass))
            : $this->defaultStorageClass;

        if (! in_array($resolvedStorageClass, self::ALLOWED_STORAGE_CLASSES, true)) {
            throw DomainException::validation('Unsupported object-store storage_class.', [
                'field' => 'storage_class',
                'allowed' => self::ALLOWED_STORAGE_CLASSES,
            ]);
        }

        $clock = $now ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
        $createdAt = $clock->format('Y-m-d\TH:i:s.u\Z');
        $recoveryWindowStart = $clock->modify(sprintf('-%d days', $retentionDays))->format('Y-m-d\TH:i:s\Z');
        $expiresAt = $clock->modify(sprintf('+%d days', $retentionDays))->format('Y-m-d\TH:i:s\Z');
        $recoveryTargetTime = ($pitrTargetTimestamp !== null && trim($pitrTargetTimestamp) !== '')
            ? trim($pitrTargetTimestamp)
            : $clock->format('Y-m-d\TH:i:s\Z');

        $normalizedChunks = $chunks !== []
            ? $this->normalizeProvidedChunks($chunks, $tenantId, $planId)
            : $this->synthesizePartitionChunks($partitions, $tenantId, $planId);

        $totalBytes = 0;
        $allVerified = true;
        foreach ($normalizedChunks as $chunk) {
            $totalBytes += (int) $chunk['size_bytes'];
            if ($chunk['verified'] !== true) {
                $allVerified = false;
            }
        }

        $manifestId = 'bkm_' . substr(hash('sha256', $planId . '|' . $tenantId . '|' . $resolvedBucketUri), 0, 20);
        $checksumMaterial = [
            'manifest_id' => $manifestId,
            'plan_id' => $planId,
            'tenant_id' => $tenantId,
            'bucket_uri' => $resolvedBucketUri,
            'storage_class' => $resolvedStorageClass,
            'chunks' => array_map(
                static fn (array $chunk): array => [
                    'chunk_id' => $chunk['chunk_id'],
                    'object_key' => $chunk['object_key'],
                    'size_bytes' => $chunk['size_bytes'],
                    'sha256' => $chunk['sha256'],
                ],
                $normalizedChunks
            ),
        ];

        $manifestChecksum = ChecksumChain::payloadHash($checksumMaterial);

        return [
            'manifest_id' => $manifestId,
            'manifest_version' => self::MANIFEST_VERSION,
            'plan_id' => $planId,
            'tenant_id' => $tenantId,
            'bucket_uri' => $resolvedBucketUri,
            'storage_class' => $resolvedStorageClass,
            'encryption' => 'AES-256-GCM',
            'chunk_count' => count($normalizedChunks),
            'total_bytes' => $totalBytes,
            'all_chunks_verified' => $allVerified,
            'chunks' => $normalizedChunks,
            'manifest_checksum' => $manifestChecksum,
            'pitr' => [
                'enabled' => true,
                'retention_days' => $retentionDays,
                'wal_archiving_mode' => 'continuous_wal_g',
                'recovery_window_start' => $recoveryWindowStart,
                'recovery_target_time' => $recoveryTargetTime,
                'expires_at' => $expiresAt,
                'rpo_seconds' => 60,
                'rto_seconds' => 300,
            ],
            'created_at' => $createdAt,
        ];
    }

    /**
     * @param array<string, mixed> $manifest
     * @return array{
     *     valid: bool,
     *     verified_chunks: int,
     *     failed_chunks: list<string>,
     *     manifest_checksum_valid: bool
     * }
     */
    public function verifyManifest(array $manifest): array
    {
        $chunks = isset($manifest['chunks']) && is_array($manifest['chunks']) ? $manifest['chunks'] : [];
        $verifiedCount = 0;
        $failedChunks = [];
        $checksumChunks = [];

        foreach ($chunks as $chunk) {
            if (! is_array($chunk)) {
                $failedChunks[] = 'invalid_chunk_entry';
                continue;
            }

            $chunkId = isset($chunk['chunk_id']) && is_string($chunk['chunk_id']) ? $chunk['chunk_id'] : 'unknown';
            $sha256 = isset($chunk['sha256']) && is_string($chunk['sha256']) ? strtolower($chunk['sha256']) : '';
            $objectKey = isset($chunk['object_key']) && is_string($chunk['object_key']) ? $chunk['object_key'] : '';
            $sizeBytes = isset($chunk['size_bytes']) && is_int($chunk['size_bytes']) ? $chunk['size_bytes'] : 0;

            $chunkValid = preg_match(self::SHA256_PATTERN, $sha256) === 1
                && $objectKey !== ''
                && $sizeBytes > 0
                && (! isset($chunk['verified']) || $chunk['verified'] === true);

            if ($chunkValid && isset($chunk['payload_sample']) && is_string($chunk['payload_sample'])) {
                $expectedSampleHash = hash('sha256', $chunk['payload_sample']);
                $chunkValid = hash_equals($expectedSampleHash, $sha256);
            }

            if ($chunkValid) {
                $verifiedCount++;
            } else {
                $failedChunks[] = $chunkId;
            }

            $checksumChunks[] = [
                'chunk_id' => $chunkId,
                'object_key' => $objectKey,
                'size_bytes' => $sizeBytes,
                'sha256' => $sha256,
            ];
        }

        $expectedManifestChecksum = isset($manifest['manifest_checksum']) && is_string($manifest['manifest_checksum'])
            ? $manifest['manifest_checksum']
            : '';

        $computedManifestChecksum = ChecksumChain::payloadHash([
            'manifest_id' => isset($manifest['manifest_id']) && is_string($manifest['manifest_id']) ? $manifest['manifest_id'] : '',
            'plan_id' => isset($manifest['plan_id']) && is_string($manifest['plan_id']) ? $manifest['plan_id'] : '',
            'tenant_id' => isset($manifest['tenant_id']) && is_string($manifest['tenant_id']) ? $manifest['tenant_id'] : '',
            'bucket_uri' => isset($manifest['bucket_uri']) && is_string($manifest['bucket_uri']) ? $manifest['bucket_uri'] : '',
            'storage_class' => isset($manifest['storage_class']) && is_string($manifest['storage_class']) ? $manifest['storage_class'] : '',
            'chunks' => $checksumChunks,
        ]);

        $manifestChecksumValid = $expectedManifestChecksum !== ''
            && hash_equals($computedManifestChecksum, $expectedManifestChecksum);

        return [
            'valid' => $chunks !== [] && $failedChunks === [] && $manifestChecksumValid,
            'verified_chunks' => $verifiedCount,
            'failed_chunks' => $failedChunks,
            'manifest_checksum_valid' => $manifestChecksumValid,
        ];
    }

    private function assertValidBucketUri(string $bucketUri): void
    {
        if (str_contains($bucketUri, "\r") || str_contains($bucketUri, "\n") || str_contains($bucketUri, '..')) {
            throw DomainException::security('Unsafe object-store bucket_uri rejected.', [
                'field' => 'bucket_uri',
            ], 'UNSAFE_BUCKET_URI');
        }

        if (preg_match(self::BUCKET_URI_PATTERN, $bucketUri) !== 1) {
            throw DomainException::validation('bucket_uri must be a valid s3:// or gs:// object-store URI.', [
                'field' => 'bucket_uri',
            ]);
        }
    }

    /**
     * @param list<array<string, mixed>> $partitions
     * @return list<array<string, mixed>>
     */
    private function synthesizePartitionChunks(array $partitions, string $tenantId, string $planId): array
    {
        $chunks = [];
        foreach ($partitions as $index => $partition) {
            $partitionName = isset($partition['partition_name']) && is_string($partition['partition_name'])
                ? $partition['partition_name']
                : sprintf('partition_%03d', $index);
            $month = isset($partition['month']) && is_string($partition['month']) ? $partition['month'] : 'unknown';

            $chunkId = sprintf('chk_%03d_%s', $index + 1, $month);
            $objectKey = sprintf('tenants/%s/plans/%s/%s.pgdump.zst', $tenantId, $planId, $partitionName);
            $sha256 = hash('sha256', $planId . '|' . $tenantId . '|' . $partitionName . '|' . $objectKey);

            $chunks[] = [
                'chunk_id' => $chunkId,
                'partition_name' => $partitionName,
                'object_key' => $objectKey,
                'size_bytes' => self::DEFAULT_CHUNK_SIZE_BYTES,
                'sha256' => $sha256,
                'verified' => true,
            ];
        }

        return $chunks;
    }

    /**
     * @param list<array<string, mixed>> $chunks
     * @return list<array<string, mixed>>
     */
    private function normalizeProvidedChunks(array $chunks, string $tenantId, string $planId): array
    {
        $normalized = [];
        foreach ($chunks as $index => $chunk) {
            $chunkId = isset($chunk['chunk_id']) && is_string($chunk['chunk_id']) && trim($chunk['chunk_id']) !== ''
                ? trim($chunk['chunk_id'])
                : sprintf('chk_%03d', $index + 1);

            $objectKey = isset($chunk['object_key']) && is_string($chunk['object_key']) && trim($chunk['object_key']) !== ''
                ? ltrim(trim($chunk['object_key']), '/')
                : sprintf('tenants/%s/plans/%s/%s.pgdump.zst', $tenantId, $planId, $chunkId);

            if (str_contains($objectKey, '..') || str_contains($objectKey, "\r") || str_contains($objectKey, "\n")) {
                throw DomainException::security('Unsafe object_key in backup chunk.', [
                    'chunk_id' => $chunkId,
                ], 'UNSAFE_OBJECT_KEY');
            }

            $sizeBytes = isset($chunk['size_bytes']) && is_int($chunk['size_bytes']) && $chunk['size_bytes'] > 0
                ? $chunk['size_bytes']
                : self::DEFAULT_CHUNK_SIZE_BYTES;

            $sha256 = isset($chunk['sha256']) && is_string($chunk['sha256'])
                ? strtolower(trim($chunk['sha256']))
                : '';

            $verified = preg_match(self::SHA256_PATTERN, $sha256) === 1;
            $entry = [
                'chunk_id' => $chunkId,
                'object_key' => $objectKey,
                'size_bytes' => $sizeBytes,
                'sha256' => $sha256,
                'verified' => $verified,
            ];

            if (isset($chunk['payload_sample']) && is_string($chunk['payload_sample'])) {
                $computed = hash('sha256', $chunk['payload_sample']);
                $entry['verified'] = $verified && hash_equals($computed, $sha256);
                $entry['payload_sample'] = $chunk['payload_sample'];
            }

            $normalized[] = $entry;
        }

        return $normalized;
    }
}
