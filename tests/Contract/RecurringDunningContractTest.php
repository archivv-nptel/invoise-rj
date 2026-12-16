<?php

declare(strict_types=1);

namespace Tests\Contract;

use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use League\OpenAPIValidation\PSR7\OperationAddress;
use League\OpenAPIValidation\PSR7\ResponseValidator;
use League\OpenAPIValidation\PSR7\ValidatorBuilder;
use Nyholm\Psr7\Factory\Psr17Factory;
use Symfony\Component\Yaml\Yaml;
use Tests\TestCase;

class RecurringDunningContractTest extends TestCase
{
    private const BASE_PATH = '/api/v2/invoise_rj/recurring-subscription-usage-dunning';

    private const MIGRATION_PATH = 'database/migrations/2026_12_16_000002_create_invoise_rj_core_f03_state_f03_table.php';

    private const OPENAPI_SPEC_PATH = 'openapi/r20-f03-recurring-subscription-usage-dunning.yaml';

    private const CLOUDEVENTS_SCHEMA_PATH = 'openapi/events/com.meridian.r20.recurring_subscription_usage_dunning.v1.json';

    private ResponseValidator $responseValidator;

    private Psr17Factory $psr17Factory;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->artisan('migrate', [
            '--path' => self::MIGRATION_PATH,
            '--database' => 'sqlite',
            '--force' => true,
        ]);

        $this->responseValidator = (new ValidatorBuilder())
            ->fromYamlFile(base_path(self::OPENAPI_SPEC_PATH))
            ->getResponseValidator();

        $this->psr17Factory = new Psr17Factory();
    }

    public function testOpenApiSpecStructureAndCloudEventsSchemaAreValid(): void
    {
        $specPath = base_path(self::OPENAPI_SPEC_PATH);
        $this->assertFileExists($specPath);

        $spec = Yaml::parseFile($specPath);
        $this->assertIsArray($spec);
        $this->assertSame('3.0.3', $spec['openapi'] ?? null);
        $this->assertSame('internal.core.v1', $spec['info']['version'] ?? null);
        $this->assertSame('R20', $spec['info']['x-canonical-owner'] ?? null);
        $this->assertSame('Core-Unique', $spec['info']['x-ownership-class'] ?? null);

        $paths = $spec['paths'] ?? [];
        $this->assertArrayHasKey(self::BASE_PATH, $paths);
        $this->assertArrayHasKey(self::BASE_PATH . '/healthz', $paths);
        $this->assertArrayHasKey(self::BASE_PATH . '/{executionId}', $paths);
        $this->assertArrayHasKey(self::BASE_PATH . '/{executionId}/transition', $paths);
        $this->assertArrayHasKey(self::BASE_PATH . '/{executionId}/stream', $paths);

        $schemas = $spec['components']['schemas'] ?? [];
        $this->assertArrayHasKey('ExecutionResponse', $schemas);
        $this->assertArrayHasKey('ErrorResponse', $schemas);
        $this->assertArrayHasKey('ProviderUnavailableEnvelope', $schemas);
        $this->assertArrayHasKey('HealthResponse', $schemas);
        $this->assertTrue($schemas['ErrorResponse']['properties']['error']['nullable'] ?? false);
        $this->assertSame(
            ['OWN20_PROVIDER_UNAVAILABLE'],
            $schemas['ProviderUnavailableEnvelope']['properties']['code']['enum'] ?? null
        );

        $eventSchemaPath = base_path(self::CLOUDEVENTS_SCHEMA_PATH);
        $this->assertFileExists($eventSchemaPath);

        $eventSchema = json_decode((string) file_get_contents($eventSchemaPath), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('https://json-schema.org/draft/2020-12/schema', $eventSchema['$schema'] ?? null);
        $this->assertSame('1.0', $eventSchema['properties']['specversion']['const'] ?? null);
        $this->assertSame(
            'com.meridian.r20.recurring_subscription_usage_dunning.v1',
            $eventSchema['properties']['type']['const'] ?? null
        );
        $this->assertSame('/invoise_rj/core/recurring/r20-f03', $eventSchema['properties']['source']['const'] ?? null);
        $this->assertSame('internal.core.v1', $eventSchema['properties']['schemaversion']['const'] ?? null);
    }

    public function testHealthzEndpointMatchesOpenApiContract(): void
    {
        $response = $this->getJson(self::BASE_PATH . '/healthz');

        $response->assertStatus(200);
        $this->assertMatchesOpenApiResponse($response, self::BASE_PATH . '/healthz', 'get');
    }

    public function testExecuteCreateReplayConflictValidationAndDegradedFallback(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-r20-contract-01',
            'X-Actor-Role' => 'billing_admin',
            'Idempotency-Key' => 'idem-r20-f03-create-001',
            'X-Correlation-Id' => 'corr-r20-f03-001',
        ];

        $payload = [
            'subscription_id' => 'sub-r20-f03-100',
            'customer_id' => 'cust-r20-f03-100',
            'plan_code' => 'enterprise_metered',
            'currency' => 'USD',
            'billing_cycle' => 'monthly',
            'usage_units' => 120,
            'unit_price_cents' => 250,
            'amount_due_cents' => 30000,
            'dunning_step' => 1,
        ];

        // 201 Created
        $createResponse = $this->postJson(self::BASE_PATH, $payload, $headers);
        $createResponse->assertStatus(201);
        $this->assertMatchesOpenApiResponse($createResponse, self::BASE_PATH, 'post');

        $created = $createResponse->json();
        $this->assertNotEmpty($created['execution_id'] ?? null);
        $this->assertSame('tenant-r20-contract-01', $created['tenant_id'] ?? null);

        // 200 OK Idempotent Replay
        $replayResponse = $this->postJson(self::BASE_PATH, $payload, $headers);
        $replayResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse($replayResponse, self::BASE_PATH, 'post');
        $this->assertSame($created['execution_id'], $replayResponse->json('execution_id'));

        // 409 Conflict when same Idempotency-Key is reused with a different payload
        $conflictPayload = array_merge($payload, ['amount_due_cents' => 99999]);
        $conflictResponse = $this->postJson(self::BASE_PATH, $conflictPayload, $headers);
        $conflictResponse->assertStatus(409);
        $this->assertMatchesOpenApiResponse($conflictResponse, self::BASE_PATH, 'post');

        // 422 Unprocessable Entity on invalid schema payload
        $invalidHeaders = array_merge($headers, [
            'Idempotency-Key' => 'idem-r20-f03-invalid-422',
            'X-Correlation-Id' => 'corr-r20-f03-422',
        ]);
        $invalidResponse = $this->postJson(self::BASE_PATH, [
            'usage_units' => -50,
            'amount_due_cents' => -10,
            'currency' => 'INVALID_CURRENCY_CODE',
        ], $invalidHeaders);
        $invalidResponse->assertStatus(422);
        $this->assertMatchesOpenApiResponse($invalidResponse, self::BASE_PATH, 'post');

        // 201 Degraded fallback with OWN20_PROVIDER_UNAVAILABLE
        $degradedHeaders = array_merge($headers, [
            'Idempotency-Key' => 'idem-r20-f03-degraded-001',
            'X-Correlation-Id' => 'corr-r20-f03-degraded-001',
        ]);
        $degradedPayload = array_merge($payload, [
            'subscription_id' => 'sub-r20-f03-degraded',
            'simulate_provider_unavailable' => true,
        ]);

        $degradedResponse = $this->postJson(self::BASE_PATH, $degradedPayload, $degradedHeaders);
        $degradedResponse->assertStatus(201);
        $this->assertMatchesOpenApiResponse($degradedResponse, self::BASE_PATH, 'post');

        $degradedBody = $degradedResponse->json();
        $this->assertTrue(
            (bool) ($degradedBody['degraded_fallback_used'] ?? $degradedBody['degraded'] ?? false),
            'Expected degraded fallback flag to be true.'
        );
        $envelope = $degradedBody['provider_unavailable']
            ?? $degradedBody['provider_envelope']
            ?? $degradedBody['fallback_envelope']
            ?? null;
        $this->assertIsArray($envelope);
        $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $envelope['code'] ?? null);
    }

    public function testSnapshotDeltaCatchUpIdorProtectionAndTransition(): void
    {
        $ownerHeaders = [
            'X-Tenant-Id' => 'tenant-r20-owner',
            'X-Actor-Role' => 'billing_admin',
            'Idempotency-Key' => 'idem-r20-f03-snap-001',
            'X-Correlation-Id' => 'corr-r20-f03-snap-001',
        ];

        $createResponse = $this->postJson(self::BASE_PATH, [
            'subscription_id' => 'sub-r20-f03-snap',
            'customer_id' => 'cust-r20-f03-snap',
            'plan_code' => 'pro_metered',
            'currency' => 'USD',
            'billing_cycle' => 'monthly',
            'usage_units' => 45,
            'unit_price_cents' => 100,
            'amount_due_cents' => 4500,
            'dunning_step' => 0,
        ], $ownerHeaders);
        $createResponse->assertStatus(201);

        $executionId = (string) $createResponse->json('execution_id');
        $this->assertNotSame('', $executionId);

        // GET /{executionId} (200 OK)
        $snapshotPath = self::BASE_PATH . '/' . $executionId;
        $snapshotResponse = $this->getJson($snapshotPath, [
            'X-Tenant-Id' => 'tenant-r20-owner',
            'X-Actor-Role' => 'billing_admin',
            'X-Correlation-Id' => 'corr-r20-f03-snap-read',
        ]);
        $snapshotResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse($snapshotResponse, self::BASE_PATH . '/{executionId}', 'get');

        // GET /{executionId}?since_clock=0 delta catch-up (200 OK)
        $deltaResponse = $this->getJson($snapshotPath . '?since_clock=0', [
            'X-Tenant-Id' => 'tenant-r20-owner',
            'X-Actor-Role' => 'billing_admin',
            'X-Correlation-Id' => 'corr-r20-f03-snap-delta',
        ]);
        $deltaResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse($deltaResponse, self::BASE_PATH . '/{executionId}', 'get');
        $deltaPayload = $deltaResponse->json();
        $this->assertTrue(
            is_array($deltaPayload['deltas'] ?? null) || is_array($deltaPayload['events'] ?? null),
            'Expected delta catch-up list in snapshot response.'
        );

        // Cross-tenant IDOR protection (403 Forbidden)
        $idorResponse = $this->getJson($snapshotPath, [
            'X-Tenant-Id' => 'tenant-r20-attacker',
            'X-Actor-Role' => 'billing_admin',
            'X-Correlation-Id' => 'corr-r20-f03-idor',
        ]);
        $idorResponse->assertStatus(403);
        $this->assertMatchesOpenApiResponse($idorResponse, self::BASE_PATH . '/{executionId}', 'get');

        // POST /{executionId}/transition (200 OK)
        $transitionResponse = $this->postJson(
            $snapshotPath . '/transition',
            [
                'target_status' => 'completed',
                'reason' => 'Invoice settled during dunning recovery',
            ],
            [
                'X-Tenant-Id' => 'tenant-r20-owner',
                'X-Actor-Role' => 'billing_admin',
                'Idempotency-Key' => 'idem-r20-f03-transition-001',
                'X-Correlation-Id' => 'corr-r20-f03-transition-001',
            ]
        );
        $transitionResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse(
            $transitionResponse,
            self::BASE_PATH . '/{executionId}/transition',
            'post'
        );
    }

    public function testStreamEndpointEmitsCompliantCloudEventsV1SseFrames(): void
    {
        $headers = [
            'X-Tenant-Id' => 'tenant-r20-stream',
            'X-Actor-Role' => 'billing_admin',
            'Idempotency-Key' => 'idem-r20-f03-stream-001',
            'X-Correlation-Id' => 'corr-r20-f03-stream-001',
        ];

        $createResponse = $this->postJson(self::BASE_PATH, [
            'subscription_id' => 'sub-r20-f03-stream',
            'customer_id' => 'cust-r20-f03-stream',
            'plan_code' => 'growth_metered',
            'currency' => 'USD',
            'billing_cycle' => 'monthly',
            'usage_units' => 80,
            'unit_price_cents' => 125,
            'amount_due_cents' => 10000,
            'dunning_step' => 1,
        ], $headers);
        $createResponse->assertStatus(201);

        $executionId = (string) $createResponse->json('execution_id');
        $streamResponse = $this->get(self::BASE_PATH . '/' . $executionId . '/stream', [
            'Accept' => 'text/event-stream',
            'X-Tenant-Id' => 'tenant-r20-stream',
            'X-Actor-Role' => 'billing_admin',
            'X-Correlation-Id' => 'corr-r20-f03-stream-read',
        ]);

        $streamResponse->assertStatus(200);

        $rawStream = method_exists($streamResponse->baseResponse, 'getCallback')
            ? $streamResponse->streamedContent()
            : (string) $streamResponse->getContent();

        $this->assertNotSame('', trim($rawStream), 'Expected non-empty SSE stream output.');
        $this->assertMatchesOpenApiResponse(
            $streamResponse,
            self::BASE_PATH . '/{executionId}/stream',
            'get',
            $rawStream
        );

        $frames = $this->extractSseJsonFrames($rawStream);
        $this->assertNotEmpty($frames, 'Expected at least one CloudEvents v1.0 JSON frame in SSE stream.');

        $schema = json_decode(
            (string) file_get_contents(base_path(self::CLOUDEVENTS_SCHEMA_PATH)),
            true,
            512,
            JSON_THROW_ON_ERROR
        );

        foreach ($frames as $event) {
            $this->assertCloudEventMatchesSchema($event, $schema, $executionId, 'tenant-r20-stream');
        }
    }

    private function assertMatchesOpenApiResponse(
        TestResponse $response,
        string $pathTemplate,
        string $method,
        ?string $rawBody = null
    ): void {
        $bodyContent = $rawBody ?? (string) $response->getContent();
        $psrResponse = $this->psr17Factory
            ->createResponse($response->getStatusCode())
            ->withBody($this->psr17Factory->createStream($bodyContent));

        foreach ($response->headers->all() as $name => $values) {
            if (!empty($values)) {
                $psrResponse = $psrResponse->withHeader((string) $name, array_map('strval', $values));
            }
        }

        $operation = new OperationAddress($pathTemplate, strtolower($method));
        $this->responseValidator->validate($operation, $psrResponse);
        $this->addToAssertionCount(1);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function extractSseJsonFrames(string $rawStream): array
    {
        $normalized = str_replace("\r\n", "\n", $rawStream);
        $blocks = explode("\n\n", $normalized);
        $frames = [];

        foreach ($blocks as $block) {
            $trimmed = trim($block);
            if ($trimmed === '') {
                continue;
            }

            $dataLines = [];
            foreach (explode("\n", $trimmed) as $line) {
                if (str_starts_with($line, 'data:')) {
                    $dataLines[] = ltrim(substr($line, 5));
                }
            }

            if ($dataLines === []) {
                continue;
            }

            $decoded = json_decode(implode("\n", $dataLines), true, 512, JSON_THROW_ON_ERROR);
            if (is_array($decoded)) {
                $frames[] = $decoded;
            }
        }

        return $frames;
    }

    /**
     * @param array<string, mixed> $event
     * @param array<string, mixed> $schema
     */
    private function assertCloudEventMatchesSchema(
        array $event,
        array $schema,
        string $expectedExecutionId,
        string $expectedTenantId
    ): void {
        foreach ($schema['required'] ?? [] as $requiredKey) {
            $this->assertArrayHasKey($requiredKey, $event, "Missing CloudEvents attribute: {$requiredKey}");
        }

        $this->assertSame('1.0', $event['specversion']);
        $this->assertSame('com.meridian.r20.recurring_subscription_usage_dunning.v1', $event['type']);
        $this->assertSame('/invoise_rj/core/recurring/r20-f03', $event['source']);
        $this->assertSame('application/json', $event['datacontenttype']);
        $this->assertSame('internal.core.v1', $event['schemaversion']);
        $this->assertSame($expectedTenantId, $event['tenantid']);
        $this->assertIsInt($event['sequence']);
        $this->assertGreaterThanOrEqual(0, $event['sequence']);
        $this->assertIsString($event['auditchecksum']);
        $this->assertNotSame('', $event['auditchecksum']);
        $this->assertIsBool($event['degradedfallback']);

        $data = $event['data'] ?? null;
        $this->assertIsArray($data);

        foreach ($schema['properties']['data']['required'] ?? [] as $requiredDataKey) {
            $this->assertArrayHasKey($requiredDataKey, $data, "Missing CloudEvents data field: {$requiredDataKey}");
        }

        $this->assertSame('R20-F03', $data['feature_id']);
        $this->assertSame('R20', $data['canonical_owner']);
        $this->assertSame($expectedExecutionId, $data['execution_id']);
        $this->assertSame($expectedTenantId, $data['tenant_id']);
        $this->assertIsString($data['status']);
        $this->assertNotSame('', $data['status']);
        $this->assertIsString($data['audit_checksum']);
        $this->assertIsString($data['correlation_id']);
        $this->assertIsBool($data['degraded_fallback_used']);
    }
}
