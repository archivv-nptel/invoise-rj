<?php

declare(strict_types=1);

namespace Tests\Contract;

use PHPUnit\Framework\TestCase;
use Sdk\V1\FrozenContractCompatibilityChecker;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksSchema;

final class FrozenSdkGatewayContractTest extends TestCase
{
    public function test_openapi_yaml_and_cloudevents_json_schema_match_core_unique_contract(): void
    {
        $root = dirname(__DIR__, 2);
        $openApiPath = $root . '/openapi/r20-f16-frozen-v1-0-openapi-grpc-typed-client-sdks.yaml';
        $eventSchemaPath = $root . '/openapi/events/com.meridian.r20.frozen_v1_0_openapi_grpc_typed_client_sdks.v1.json';

        self::assertFileExists($openApiPath);
        self::assertFileExists($eventSchemaPath);

        $openApiContent = (string) file_get_contents($openApiPath);
        self::assertStringContainsString('/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks', $openApiContent);
        self::assertStringContainsString('Core-Unique', $openApiContent);
        self::assertStringContainsString('internal.core.v1', $openApiContent);
        self::assertStringContainsString('/healthz:', $openApiContent);
        self::assertStringContainsString('/grants:', $openApiContent);
        self::assertStringContainsString('/{id}:', $openApiContent);

        $schemaRaw = (string) file_get_contents($eventSchemaPath);
        $eventSchema = json_decode($schemaRaw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($eventSchema);

        self::assertSame('1.0', $eventSchema['properties']['specversion']['const']);
        self::assertSame(FrozenV10OpenapiGrpcTypedClientSdksSchema::EVENT_TYPE, $eventSchema['properties']['type']['const']);
        self::assertSame(FrozenV10OpenapiGrpcTypedClientSdksSchema::EVENT_SOURCE, $eventSchema['properties']['source']['const']);
        self::assertSame(FrozenV10OpenapiGrpcTypedClientSdksSchema::CONTRACT_SCHEMA, $eventSchema['properties']['dataschema']['const']);
        self::assertSame(FrozenV10OpenapiGrpcTypedClientSdksSchema::CONTRACT_ID, $eventSchema['properties']['contractid']['const']);

        $schema = new FrozenV10OpenapiGrpcTypedClientSdksSchema();
        $checker = new FrozenContractCompatibilityChecker();
        $manifest = $checker->buildTypedSdkManifest(['typescript', 'python']);

        $envelope = $schema->buildCloudEvent(
            eventId: 'evt_contract_001',
            tenantId: 'tenant-contract',
            subject: 'grant/grant_contract_001',
            data: [
                'grant_id' => 'grant_contract_001',
                'client_name' => 'Contract Test Client',
                'key_prefix' => 'inv_v1_abcd1234',
                'scopes' => ['sdk:v1:invoices:read'],
                'expires_at' => '2027-01-17T10:00:00.000000Z',
                'frozen_version' => FrozenContractCompatibilityChecker::FROZEN_VERSION,
                'contract_fingerprint' => $manifest['contract_fingerprint'],
            ],
            idempotencyKey: 'idem-contract-001'
        );

        self::assertTrue($schema->validateCloudEventEnvelope($envelope));

        /** @var list<string> $requiredFields */
        $requiredFields = $eventSchema['required'];
        foreach ($requiredFields as $field) {
            self::assertArrayHasKey($field, $envelope);
        }
    }

    public function test_proto3_frozen_gateway_and_typed_typescript_sdk_exist(): void
    {
        $root = dirname(__DIR__, 2);

        $protoPath = $root . '/openapi/proto/r20_f16_frozen_v1_gateway.proto';
        self::assertFileExists($protoPath);
        $proto = (string) file_get_contents($protoPath);
        self::assertStringContainsString('syntax = "proto3";', $proto);
        self::assertStringContainsString('package invoise_rj.sdk.v1;', $proto);
        self::assertStringContainsString('service FrozenGatewayService', $proto);
        self::assertStringContainsString('rpc IssueApiKeyGrant', $proto);

        $tsPath = $root . '/sdk/v1/client/invoise_rj_v1_client.ts';
        self::assertFileExists($tsPath);
        $ts = (string) file_get_contents($tsPath);
        self::assertStringContainsString('class InvoiseRjV1Client', $ts);
        self::assertStringContainsString('/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks', $ts);
        self::assertStringContainsString('internal.core.v1', $ts);
    }
}
