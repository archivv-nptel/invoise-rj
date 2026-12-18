<?php

declare(strict_types=1);

namespace Tests\Contract;

use Integrations\N8n\CloudEventSigner;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeSchema;
use PHPUnit\Framework\TestCase;

final class R03CloudEventsBridgeContractTest extends TestCase
{
    public function test_openapi_specification_declares_own05_contract_and_all_routes(): void
    {
        $specPath = dirname(__DIR__, 2) . '/openapi/r20-f13-r03-cloudevents-durable-workflow-bridge.yaml';
        self::assertFileExists($specPath);

        $content = file_get_contents($specPath);
        self::assertIsString($content);
        self::assertStringContainsString('/api/v2/invoise_rj/r03-cloudevents-durable-workflow-bridge', $content);
        self::assertStringContainsString('OWN-05', $content);
        self::assertStringContainsString('contracts.workflow.cloudevents.v1', $content);
        self::assertStringContainsString('/healthz:', $content);
        self::assertStringContainsString('/events:', $content);
        self::assertStringContainsString('/outbox/poll:', $content);
        self::assertStringContainsString('/{id}:', $content);
        self::assertStringContainsString('X-Tenant-Id', $content);
        self::assertStringContainsString('X-Tenant-Scopes', $content);
        self::assertStringContainsString('Idempotency-Key', $content);
    }

    public function test_cloudevents_json_schema_matches_generated_envelope(): void
    {
        $schemaPath = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.r03_cloudevents_durable_workflow_bridge.v1.json';
        self::assertFileExists($schemaPath);

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $jsonSchema = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($jsonSchema);
        self::assertSame('1.0', $jsonSchema['properties']['specversion']['const']);
        self::assertSame(CloudEventSigner::EVENT_TYPE, $jsonSchema['properties']['type']['const']);
        self::assertSame(CloudEventSigner::EVENT_SOURCE, $jsonSchema['properties']['source']['const']);
        self::assertSame('OWN-05', $jsonSchema['properties']['contractid']['const']);
        self::assertSame('contracts.workflow.cloudevents.v1', $jsonSchema['properties']['dataschema']['const']);

        $signer = new CloudEventSigner('contract-test-secret');
        $schema = new R03CloudEventsDurableWorkflowBridgeSchema($signer);

        $envelope = $schema->buildCloudEvent(
            eventId: 'ce_contract_01',
            tenantId: 'tenant-contract',
            subject: 'invoice/inv_900',
            data: ['workflow_key' => 'invoice.paid.sync', 'invoice_id' => 'inv_900'],
            idempotencyKey: 'idem-contract-01'
        );

        foreach ($jsonSchema['required'] as $requiredField) {
            self::assertArrayHasKey($requiredField, $envelope);
        }

        self::assertTrue($schema->validateCloudEventEnvelope($envelope));

        $invalidEnvelope = $envelope;
        $invalidEnvelope['type'] = 'com.meridian.wrong.type';
        self::assertFalse($schema->validateCloudEventEnvelope($invalidEnvelope));
    }
}
