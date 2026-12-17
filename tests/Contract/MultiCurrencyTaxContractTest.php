<?php

declare(strict_types=1);

namespace Tests\Contract;

use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use League\OpenAPIValidation\PSR7\OperationAddress;
use League\OpenAPIValidation\PSR7\ResponseValidator;
use League\OpenAPIValidation\PSR7\ValidatorBuilder;
use Nyholm\Psr7\Response as Psr7Response;
use Tests\TestCase;

class MultiCurrencyTaxContractTest extends TestCase
{
    private const BASE_PATH = '/api/v2/invoise_rj/multi-currency-automated-tax-gst';
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const CLOUD_EVENT_TYPE = 'com.meridian.r20.multi_currency_automated_tax_gst.v1';
    private const CLOUD_EVENT_SOURCE = '/invoise_rj/core/multi-currency/r20-f02';

    private ResponseValidator $responseValidator;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->runFeatureMigrations();

        $specPath = base_path('openapi/r20-f02-multi-currency-automated-tax-gst.yaml');
        $this->assertFileExists($specPath);

        $this->responseValidator = (new ValidatorBuilder())
            ->fromYamlFile($specPath)
            ->getResponseValidator();
    }

    public function testOpenApiSpecParsesCleanlyAndDeclaresAllRequiredPathsAndSchemas(): void
    {
        $schema = $this->responseValidator->getSchema();

        $this->assertSame('3.0.3', $schema->openapi);
        $this->assertSame(self::SCHEMA_VERSION, $schema->info->version);

        $expectedPaths = [
            self::BASE_PATH,
            self::BASE_PATH . '/healthz',
            self::BASE_PATH . '/{executionId}',
            self::BASE_PATH . '/{executionId}/transition',
            self::BASE_PATH . '/{executionId}/stream',
        ];

        foreach ($expectedPaths as $expectedPath) {
            $this->assertTrue(
                isset($schema->paths[$expectedPath]),
                sprintf('OpenAPI spec is missing required path: %s', $expectedPath)
            );
        }

        $expectedSchemas = [
            'ExecuteRequest',
            'LineItemInput',
            'TransitionRequest',
            'ExecutionResponse',
            'ProviderUnavailableEnvelope',
            'ErrorResponse',
            'HealthResponse',
        ];

        foreach ($expectedSchemas as $schemaName) {
            $this->assertTrue(
                isset($schema->components->schemas[$schemaName]),
                sprintf('OpenAPI spec is missing required schema: %s', $schemaName)
            );
        }
    }

    public function testHealthzResponseConformsToOpenApiContract(): void
    {
        $response = $this->getJson(self::BASE_PATH . '/healthz');

        $response->assertStatus(200);
        $this->assertMatchesOpenApiResponse($response, self::BASE_PATH . '/healthz', 'get');
    }

    public function testExecuteReplayConflictShowTransitionAndIdorConformToOpenApiContract(): void
    {
        $tenantA = 'tenant-r20-contract-a';
        $tenantB = 'tenant-r20-contract-b';
        $idempotencyKey = 'idem-r20-f02-contract-001';
        $payload = $this->buildValidExecutePayload($tenantA, $idempotencyKey);

        // 1. 201 Created on initial execute
        $createResponse = $this->postJson(
            self::BASE_PATH,
            $payload,
            $this->tenantHeaders($tenantA, $idempotencyKey, 'corr-r20-create-001')
        );
        $createResponse->assertStatus(201);
        $this->assertMatchesOpenApiResponse($createResponse, self::BASE_PATH, 'post');

        $createdBody = $createResponse->json();
        $executionId = (string) ($createdBody['execution_id'] ?? '');
        $this->assertNotSame('', $executionId);
        $this->assertFalse((bool) ($createdBody['replayed'] ?? true));
        $this->assertSame(self::SCHEMA_VERSION, $createdBody['schema_version'] ?? null);

        // 2. 200 OK on idempotent replay with identical payload
        $replayResponse = $this->postJson(
            self::BASE_PATH,
            $payload,
            $this->tenantHeaders($tenantA, $idempotencyKey, 'corr-r20-replay-001')
        );
        $replayResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse($replayResponse, self::BASE_PATH, 'post');
        $this->assertTrue((bool) ($replayResponse->json('replayed') ?? false));
        $this->assertSame($executionId, $replayResponse->json('execution_id'));

        // 3. 409 Conflict on same idempotency key with mutated payload
        $conflictingPayload = $payload;
        $conflictingPayload['target_currency'] = 'EUR';
        $conflictResponse = $this->postJson(
            self::BASE_PATH,
            $conflictingPayload,
            $this->tenantHeaders($tenantA, $idempotencyKey, 'corr-r20-conflict-001')
        );
        $conflictResponse->assertStatus(409);
        $this->assertMatchesOpenApiResponse($conflictResponse, self::BASE_PATH, 'post');

        // 4. 200 OK on show for owning tenant
        $showResponse = $this->getJson(
            self::BASE_PATH . '/' . $executionId,
            $this->tenantHeaders($tenantA, null, 'corr-r20-show-001')
        );
        $showResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse($showResponse, self::BASE_PATH . '/{executionId}', 'get');
        $this->assertSame($executionId, $showResponse->json('execution_id'));

        // 5. 403 Forbidden on cross-tenant IDOR attempt
        $idorResponse = $this->getJson(
            self::BASE_PATH . '/' . $executionId,
            $this->tenantHeaders($tenantB, null, 'corr-r20-idor-001')
        );
        $idorResponse->assertStatus(403);
        $this->assertMatchesOpenApiResponse($idorResponse, self::BASE_PATH . '/{executionId}', 'get');

        // 6. 200 OK on valid state transition
        $currentVersion = (int) ($showResponse->json('version') ?? 1);
        $transitionResponse = $this->postJson(
            self::BASE_PATH . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'settled',
                'expected_version' => $currentVersion,
                'checkpoint_note' => 'Contract verification transition checkpoint',
            ],
            $this->tenantHeaders($tenantA, null, 'corr-r20-transition-001')
        );
        $transitionResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse(
            $transitionResponse,
            self::BASE_PATH . '/{executionId}/transition',
            'post'
        );
        $this->assertGreaterThan($currentVersion, (int) ($transitionResponse->json('version') ?? 0));
    }

    public function testSchemaValidationErrorConformsToOpenApiContract(): void
    {
        $tenantA = 'tenant-r20-contract-schema';
        $invalidPayload = [
            'schema_version' => 'invalid.schema.v999',
            'idempotency_key' => 'idem-r20-f02-invalid-422',
            'base_currency' => 'USD',
            'target_currency' => 'INR',
            'line_items' => [],
        ];

        $response = $this->postJson(
            self::BASE_PATH,
            $invalidPayload,
            $this->tenantHeaders($tenantA, 'idem-r20-f02-invalid-422', 'corr-r20-422-001')
        );

        $response->assertStatus(422);
        $this->assertMatchesOpenApiResponse($response, self::BASE_PATH, 'post');
    }

    public function testDegradedFallbackExecutionWithProviderUnavailableConformsToOpenApiContract(): void
    {
        $tenantA = 'tenant-r20-contract-degraded';
        $idempotencyKey = 'idem-r20-f02-degraded-001';
        $payload = $this->buildValidExecutePayload($tenantA, $idempotencyKey);
        $payload['simulate_provider_outage'] = true;

        $response = $this->postJson(
            self::BASE_PATH,
            $payload,
            array_merge(
                $this->tenantHeaders($tenantA, $idempotencyKey, 'corr-r20-degraded-001'),
                ['X-Simulate-Provider-Outage' => 'true']
            )
        );

        $response->assertStatus(201);
        $this->assertMatchesOpenApiResponse($response, self::BASE_PATH, 'post');

        $body = $response->json();
        $this->assertTrue((bool) ($body['degraded_fallback_used'] ?? false));
        $this->assertIsArray($body['error_envelope'] ?? null);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $body['error_envelope']['code'] ?? null);
        $this->assertTrue((bool) ($body['error_envelope']['degraded_fallback_used'] ?? false));
        $this->assertIsBool($body['error_envelope']['retryable'] ?? null);
        $this->assertNotEmpty($body['error_envelope']['correlation_id'] ?? null);
    }

    public function testCloudEventsSchemaAndLiveSseStreamCompliance(): void
    {
        $eventSchemaPath = base_path('openapi/events/com.meridian.r20.multi_currency_automated_tax_gst.v1.json');
        $this->assertFileExists($eventSchemaPath);

        $decodedSchema = json_decode((string) file_get_contents($eventSchemaPath), true);
        $this->assertIsArray($decodedSchema);
        $this->assertSame('https://json-schema.org/draft/2020-12/schema', $decodedSchema['$schema'] ?? null);
        $this->assertSame('1.0', $decodedSchema['properties']['specversion']['const'] ?? null);
        $this->assertSame(self::CLOUD_EVENT_SOURCE, $decodedSchema['properties']['source']['const'] ?? null);
        $this->assertSame(self::CLOUD_EVENT_TYPE, $decodedSchema['properties']['type']['const'] ?? null);
        $this->assertSame('string', $decodedSchema['properties']['datacontenttype']['type'] ?? null);
        $this->assertSame('application/json', $decodedSchema['properties']['datacontenttype']['const'] ?? null);
        $this->assertSame(self::SCHEMA_VERSION, $decodedSchema['properties']['schemaversion']['const'] ?? null);

        $requiredProps = $decodedSchema['required'] ?? [];
        foreach (['specversion', 'id', 'source', 'type', 'datacontenttype', 'subject', 'tenantid', 'correlationid', 'schemaversion', 'data'] as $prop) {
            $this->assertContains($prop, $requiredProps);
        }

        $tenantA = 'tenant-r20-contract-sse';
        $idempotencyKey = 'idem-r20-f02-sse-001';
        $createResponse = $this->postJson(
            self::BASE_PATH,
            $this->buildValidExecutePayload($tenantA, $idempotencyKey),
            $this->tenantHeaders($tenantA, $idempotencyKey, 'corr-r20-sse-001')
        );
        $createResponse->assertStatus(201);
        $executionId = (string) $createResponse->json('execution_id');

        $streamResponse = $this->get(
            self::BASE_PATH . '/' . $executionId . '/stream',
            array_merge(
                $this->tenantHeaders($tenantA, null, 'corr-r20-sse-stream-001'),
                ['Accept' => 'text/event-stream']
            )
        );
        $streamResponse->assertStatus(200);
        $contentType = (string) $streamResponse->headers->get('Content-Type', '');
        $this->assertStringContainsString('text/event-stream', $contentType);

        $rawStream = $streamResponse->streamedContent();
        $this->assertNotSame('', trim($rawStream));

        $events = $this->parseSseCloudEvents($rawStream);
        $this->assertNotEmpty($events, 'Expected at least one CloudEvent frame in SSE stream.');

        foreach ($events as $event) {
            $this->assertSame('1.0', $event['specversion'] ?? null);
            $this->assertSame(self::CLOUD_EVENT_TYPE, $event['type'] ?? null);
            $this->assertSame(self::CLOUD_EVENT_SOURCE, $event['source'] ?? null);
            $this->assertSame('application/json', $event['datacontenttype'] ?? null);
            $this->assertSame(self::SCHEMA_VERSION, $event['schemaversion'] ?? null);
            $this->assertSame($tenantA, $event['tenantid'] ?? null);
            $this->assertNotEmpty($event['id'] ?? null);
            $this->assertNotEmpty($event['subject'] ?? null);
            $this->assertNotEmpty($event['correlationid'] ?? null);
            $this->assertIsArray($event['data'] ?? null);
            $this->assertSame($executionId, $event['data']['execution_id'] ?? null);
        }
    }

    public function testProtobufContractExistsAndDeclaresBidirectionalTransformBatchStreamRpc(): void
    {
        $protoPath = base_path('openapi/proto/r20_f02_multi_currency_tax.proto');
        $this->assertFileExists($protoPath);

        $protoContent = (string) file_get_contents($protoPath);

        $this->assertStringContainsString('syntax = "proto3";', $protoContent);
        $this->assertStringContainsString('package meridian.r20.f02.multicurrencytax.v1;', $protoContent);
        $this->assertMatchesRegularExpression(
            '/rpc\s+TransformBatchStream\s*\(\s*stream\s+TransformBatchChunkRequest\s*\)\s+returns\s*\(\s*stream\s+TransformBatchChunkResponse\s*\)\s*;/',
            $protoContent
        );
        $this->assertMatchesRegularExpression(
            '/rpc\s+HealthCheck\s*\(\s*HealthCheckRequest\s*\)\s+returns\s*\(\s*HealthCheckResponse\s*\)\s*;/',
            $protoContent
        );

        $requiredMessages = [
            'LineItem',
            'TaxBreakdown',
            'TransformBatchChunkRequest',
            'TransformBatchChunkResponse',
            'ProviderUnavailableError',
            'HealthCheckRequest',
            'HealthCheckResponse',
        ];

        foreach ($requiredMessages as $messageName) {
            $this->assertMatchesRegularExpression(
                '/message\s+' . preg_quote($messageName, '/') . '\s*\{/',
                $protoContent,
                sprintf('Proto contract is missing message definition: %s', $messageName)
            );
        }
    }

    private function runFeatureMigrations(): void
    {
        $patterns = [
            database_path('migrations/*r20_f02*.php'),
            database_path('migrations/*f02_state_f02*.php'),
            database_path('migrations/*multi_currency*.php'),
        ];

        $migrationFiles = [];
        foreach ($patterns as $pattern) {
            $matched = glob($pattern);
            if (is_array($matched)) {
                foreach ($matched as $file) {
                    $migrationFiles[$file] = $file;
                }
            }
        }

        ksort($migrationFiles);

        foreach ($migrationFiles as $migrationFile) {
            $relativePath = ltrim(
                str_replace(base_path(), '', $migrationFile),
                DIRECTORY_SEPARATOR
            );

            $this->artisan('migrate', [
                '--database' => 'sqlite',
                '--path' => $relativePath,
                '--force' => true,
            ])->assertSuccessful();
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function buildValidExecutePayload(string $tenantId, string $idempotencyKey): array
    {
        return [
            'schema_version' => self::SCHEMA_VERSION,
            'base_currency' => 'USD',
            'target_currency' => 'INR',
            'jurisdiction' => 'IN',
            'tax_regime' => 'IN_GST',
            'reverse_charge' => false,
            'peppol_scheme_id' => '0088',
            'fx_rate_override' => '84.00000000',
            'batch_window_size' => 50,
            'line_items' => [
                [
                    'line_id' => 'line-001',
                    'description' => 'Enterprise Cloud Billing Engine License',
                    'quantity' => '2.0000',
                    'unit_amount' => '150.0000',
                    'source_currency' => 'USD',
                    'tax_category' => 'S',
                ],
            ],
            'metadata' => [
                'invoice_reference' => 'INV-2026-R20-001',
                'channel' => 'contract-suite',
            ],
        ];
    }

    /**
     * @return array<string, string>
     */
    private function tenantHeaders(
        string $tenantId,
        ?string $idempotencyKey,
        string $correlationId
    ): array {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => 'billing_operator',
            'X-Correlation-Id' => $correlationId,
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    private function assertMatchesOpenApiResponse(
        TestResponse $response,
        string $specPath,
        string $method
    ): void {
        $psrHeaders = [];
        foreach ($response->headers->all() as $name => $values) {
            $psrHeaders[$name] = array_values(array_map('strval', $values));
        }

        $psrResponse = new Psr7Response(
            $response->getStatusCode(),
            $psrHeaders,
            (string) $response->getContent()
        );

        $operation = new OperationAddress($specPath, strtolower($method));
        $this->responseValidator->validate($operation, $psrResponse);

        $this->addToAssertionCount(1);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function parseSseCloudEvents(string $rawStream): array
    {
        $normalized = str_replace("\r\n", "\n", $rawStream);
        $blocks = preg_split('/\n\n+/', trim($normalized)) ?: [];
        $events = [];

        foreach ($blocks as $block) {
            $dataLines = [];
            foreach (explode("\n", $block) as $line) {
                if (str_starts_with($line, 'data:')) {
                    $dataLines[] = ltrim(substr($line, 5), ' ');
                }
            }

            if ($dataLines === []) {
                continue;
            }

            $decoded = json_decode(implode("\n", $dataLines), true);
            if (is_array($decoded)) {
                $events[] = $decoded;
            }
        }

        return $events;
    }
}
