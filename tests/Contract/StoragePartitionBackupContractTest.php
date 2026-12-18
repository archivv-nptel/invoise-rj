<?php

declare(strict_types=1);

namespace Tests\Contract;

use Db\Storage\PostgresObjectStorePartitioningBackupSchema;
use PHPUnit\Framework\TestCase;

final class StoragePartitionBackupContractTest extends TestCase
{
    public function test_openapi_specification_declares_core_unique_contract_and_all_routes(): void
    {
        $specPath = dirname(__DIR__, 2) . '/openapi/r20-f17-postgres-object-store-partitioning-backup.yaml';
        self::assertFileExists($specPath);

        $content = file_get_contents($specPath);
        self::assertIsString($content);
        self::assertStringContainsString('/api/v2/invoise_rj/postgres-object-store-partitioning-backup', $content);
        self::assertStringContainsString('Core-Unique', $content);
        self::assertStringContainsString('internal.core.v1', $content);
        self::assertStringContainsString('/healthz:', $content);
        self::assertStringContainsString('/partitions:', $content);
        self::assertStringContainsString('/{id}:', $content);
        self::assertStringContainsString('X-Tenant-Id', $content);
        self::assertStringContainsString('X-Tenant-Scopes', $content);
        self::assertStringContainsString('Idempotency-Key', $content);
    }

    public function test_cloudevents_json_schema_matches_generated_envelope(): void
    {
        $schemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.postgres_object_store_partitioning_backup.v1.json';
        self::assertFileExists($schemaPath);

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $jsonSchema = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($jsonSchema);
        self::assertSame('1.0', $jsonSchema['properties']['specversion']['const']);
        self::assertSame(PostgresObjectStorePartitioningBackupSchema::EVENT_TYPE, $jsonSchema['properties']['type']['const']);
        self::assertSame(PostgresObjectStorePartitioningBackupSchema::EVENT_SOURCE, $jsonSchema['properties']['source']['const']);
        self::assertSame('Core-Unique', $jsonSchema['properties']['contractid']['const']);
        self::assertSame('internal.core.v1', $jsonSchema['properties']['dataschema']['const']);

        $schema = new PostgresObjectStorePartitioningBackupSchema();

        $envelope = $schema->buildCloudEvent(
            eventId: 'spb_contract_01',
            tenantId: 'tenant-contract',
            subject: 'storage/partition-plan/invoices/spb_contract_01',
            data: [
                'plan_id' => 'spb_contract_01',
                'table_name' => 'invoices',
                'tenant_bucket' => 11,
                'partition_count' => 3,
                'manifest_id' => 'bkm_contract_01',
                'manifest_checksum' => str_repeat('a', 64),
                'pitr_retention_days' => 35,
                'sla_p95_ms' => 24.5,
                'sla_met' => true,
            ],
            idempotencyKey: 'idem-contract-f17-01'
        );

        foreach ($jsonSchema['required'] as $requiredField) {
            self::assertArrayHasKey($requiredField, $envelope);
        }

        self::assertTrue($schema->validateCloudEventEnvelope($envelope));

        $invalidEnvelope = $envelope;
        $invalidEnvelope['type'] = 'com.meridian.wrong.type';
        self::assertFalse($schema->validateCloudEventEnvelope($invalidEnvelope));

        $tamperedDataEnvelope = $envelope;
        $tamperedDataEnvelope['data']['partition_count'] = 999;
        self::assertFalse($schema->validateCloudEventEnvelope($tamperedDataEnvelope));
    }
}
