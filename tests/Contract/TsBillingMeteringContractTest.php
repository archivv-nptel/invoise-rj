<?php

declare(strict_types=1);

namespace Tests\Contract;

use DateTimeImmutable;
use DateTimeInterface;
use GuzzleHttp\Psr7\Response as Psr7Response;
use GuzzleHttp\Psr7\ServerRequest;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Testing\TestResponse;
use League\OpenAPIValidation\PSR7\Exception\ValidationFailed;
use League\OpenAPIValidation\PSR7\OperationAddress;
use League\OpenAPIValidation\PSR7\ResponseValidator;
use League\OpenAPIValidation\PSR7\ServerRequestValidator;
use League\OpenAPIValidation\PSR7\ValidatorBuilder;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Tests\TestCase;

class TsBillingMeteringContractTest extends TestCase
{
    private const BASE_PATH = '/api/v2/invoise_rj/ts-billing-metering-sidecar-api';
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const EVENT_TYPE = 'com.meridian.r20.ts_billing_metering_sidecar_api.v1';

    private ServerRequestValidator $requestValidator;
    private ResponseValidator $responseValidator;

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
        ]);
        DB::purge('sqlite');
        DB::setDefaultConnection('sqlite');

        $this->runFeatureMigration();

        $builder = (new ValidatorBuilder())->fromYamlFile($this->openApiSpecPath());
        $this->requestValidator = $builder->getServerRequestValidator();
        $this->responseValidator = $builder->getResponseValidator();
    }

    public function test_openapi_yaml_parses_cleanly_with_all_contract_paths(): void
    {
        $specPath = $this->openApiSpecPath();
        $this->assertFileExists($specPath);

        $builder = (new ValidatorBuilder())->fromYamlFile($specPath);
        $schema = $builder->getServerRequestValidator()->getSchema();

        $this->assertSame('3.0.3', $schema->openapi);
        $this->assertArrayHasKey(self::BASE_PATH . '/healthz', $schema->paths->getPaths());
        $this->assertArrayHasKey(self::BASE_PATH, $schema->paths->getPaths());
        $this->assertArrayHasKey(self::BASE_PATH . '/{executionId}', $schema->paths->getPaths());
        $this->assertArrayHasKey(self::BASE_PATH . '/{executionId}/transitions', $schema->paths->getPaths());
        $this->assertArrayHasKey(self::BASE_PATH . '/{executionId}/stream', $schema->paths->getPaths());
    }

    public function test_healthz_request_and_response_validate_against_openapi(): void
    {
        $path = self::BASE_PATH . '/healthz';
        $headers = ['Accept' => 'application/json'];

        $this->validatePsrRequest('GET', $path, $headers);

        $response = $this->withHeaders($headers)->get($path);
        $response->assertStatus(200);

        $this->validatePsrResponse($path, 'get', $response);

        $payload = $response->json();
        $this->assertSame('R20-F01', $payload['feature_id']);
        $this->assertSame('R20', $payload['owner']);
        $this->assertSame(self::SCHEMA_VERSION, $payload['schema_version']);
    }

    public function test_execute_endpoint_validates_created_replay_conflict_and_invalid_schema(): void
    {
        $idempotencyKey = 'idem-contract-r20-f01-001';
        $headers = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', $idempotencyKey, 'corr-exec-001', 'zed-token-0001');
        $validPayload = $this->sampleExecutePayload();

        // 201 Created
        $this->validatePsrRequest('POST', self::BASE_PATH, $headers, $validPayload);
        $createdResponse = $this->withHeaders($headers)->postJson(self::BASE_PATH, $validPayload);
        $createdResponse->assertStatus(201);
        $this->validatePsrResponse(self::BASE_PATH, 'post', $createdResponse);

        // 200 Idempotent Replay
        $this->validatePsrRequest('POST', self::BASE_PATH, $headers, $validPayload);
        $replayResponse = $this->withHeaders($headers)->postJson(self::BASE_PATH, $validPayload);
        $replayResponse->assertStatus(200);
        $this->validatePsrResponse(self::BASE_PATH, 'post', $replayResponse);
        $this->assertTrue((bool) $replayResponse->json('replayed'));
        $this->assertSame($createdResponse->json('execution_id'), $replayResponse->json('execution_id'));

        // 409 Conflict (same Idempotency-Key with different payload)
        $conflictingPayload = $validPayload;
        $conflictingPayload['billing_period'] = '2026-11';
        $conflictingPayload['metering_events'][0]['quantity'] = 999;

        $this->validatePsrRequest('POST', self::BASE_PATH, $headers, $conflictingPayload);
        $conflictResponse = $this->withHeaders($headers)->postJson(self::BASE_PATH, $conflictingPayload);
        $conflictResponse->assertStatus(409);
        $this->validatePsrResponse(self::BASE_PATH, 'post', $conflictResponse);

        // 422 Invalid Schema
        $invalidHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', 'idem-contract-r20-f01-invalid', 'corr-exec-422');
        $invalidPayload = $validPayload;
        $invalidPayload['schema_version'] = 'invalid.core.v0';

        $requestRejected = false;
        try {
            $this->validatePsrRequest('POST', self::BASE_PATH, $invalidHeaders, $invalidPayload);
        } catch (ValidationFailed) {
            $requestRejected = true;
        }
        $this->assertTrue($requestRejected, 'OpenAPI request validator must reject an invalid schema_version.');

        $invalidResponse = $this->withHeaders($invalidHeaders)->postJson(self::BASE_PATH, $invalidPayload);
        $invalidResponse->assertStatus(422);
        $this->validatePsrResponse(self::BASE_PATH, 'post', $invalidResponse);
    }

    public function test_get_execution_validates_ok_cross_tenant_forbidden_and_not_found(): void
    {
        $createHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', 'idem-contract-get-001', 'corr-get-create');
        $created = $this->withHeaders($createHeaders)->postJson(self::BASE_PATH, $this->sampleExecutePayload());
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');
        $this->assertNotSame('', $executionId);

        $openApiPath = self::BASE_PATH . '/{executionId}';
        $concretePath = self::BASE_PATH . '/' . $executionId;

        // 200 OK
        $alphaHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', null, 'corr-get-200', 'zed-get-200');
        $this->validatePsrRequest('GET', $concretePath, $alphaHeaders);
        $okResponse = $this->withHeaders($alphaHeaders)->get($concretePath);
        $okResponse->assertStatus(200);
        $this->validatePsrResponse($openApiPath, 'get', $okResponse);

        // 403 Cross-tenant
        $betaHeaders = $this->buildTenantHeaders('tenant-beta', 'billing_admin', null, 'corr-get-403');
        $this->validatePsrRequest('GET', $concretePath, $betaHeaders);
        $forbiddenResponse = $this->withHeaders($betaHeaders)->get($concretePath);
        $forbiddenResponse->assertStatus(403);
        $this->validatePsrResponse($openApiPath, 'get', $forbiddenResponse);

        // 404 Not Found
        $missingPath = self::BASE_PATH . '/exec-nonexistent-r20-f01';
        $notFoundHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', null, 'corr-get-404');
        $this->validatePsrRequest('GET', $missingPath, $notFoundHeaders);
        $notFoundResponse = $this->withHeaders($notFoundHeaders)->get($missingPath);
        $notFoundResponse->assertStatus(404);
        $this->validatePsrResponse($openApiPath, 'get', $notFoundResponse);
    }

    public function test_transitions_endpoint_validates_ok_and_invalid_transition_conflict(): void
    {
        $createHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', 'idem-contract-trans-001', 'corr-trans-create');
        $created = $this->withHeaders($createHeaders)->postJson(self::BASE_PATH, $this->sampleExecutePayload());
        $created->assertStatus(201);

        $executionId = (string) $created->json('execution_id');
        $initialStatus = (string) $created->json('status');
        $openApiPath = self::BASE_PATH . '/{executionId}/transitions';
        $concretePath = self::BASE_PATH . '/' . $executionId . '/transitions';
        $headers = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', null, 'corr-trans-200', 'zed-trans-200');

        // 200 OK valid transition
        $candidateStatuses = [
            'running',
            'processing',
            'metered',
            'validated',
            'billed',
            'invoiced',
            'COMPLETED',
            'METERING',
            'CANCELLED',
        ];

        $transitionedResponse = null;
        $transitionedStatus = null;

        foreach ($candidateStatuses as $candidate) {
            if ($candidate === $initialStatus) {
                continue;
            }

            $transitionPayload = [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => $candidate,
                'checkpoint_note' => 'Contract test transition checkpoint',
            ];

            $this->validatePsrRequest('POST', $concretePath, $headers, $transitionPayload);
            $attempt = $this->withHeaders($headers)->postJson($concretePath, $transitionPayload);

            if ($attempt->getStatusCode() === 200) {
                $transitionedResponse = $attempt;
                $transitionedStatus = (string) $attempt->json('status');
                break;
            }
        }

        $this->assertNotNull(
            $transitionedResponse,
            sprintf('Expected at least one valid transition from initial status "%s".', $initialStatus)
        );
        $this->validatePsrResponse($openApiPath, 'post', $transitionedResponse);

        // 409 Invalid Transition (attempt backward transition to initial status, then self-transition if needed)
        $conflictHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', null, 'corr-trans-409');
        $conflictCandidates = array_values(array_unique(['METERING', 'QUEUED', $initialStatus, (string) $transitionedStatus]));
        $conflictResponse = null;

        foreach ($conflictCandidates as $invalidTarget) {
            $conflictPayload = [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => $invalidTarget,
                'checkpoint_note' => 'Intentional invalid transition contract test',
            ];

            $this->validatePsrRequest('POST', $concretePath, $conflictHeaders, $conflictPayload);
            $attempt = $this->withHeaders($conflictHeaders)->postJson($concretePath, $conflictPayload);

            if ($attempt->getStatusCode() === 409) {
                $conflictResponse = $attempt;
                break;
            }
        }

        $this->assertNotNull($conflictResponse, 'Expected a 409 Conflict for an invalid state transition.');
        $this->validatePsrResponse($openApiPath, 'post', $conflictResponse);
    }

    public function test_stream_endpoint_validates_sse_and_cloudevents_schema(): void
    {
        $createHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', 'idem-contract-stream-001', 'corr-stream-create');
        $created = $this->withHeaders($createHeaders)->postJson(self::BASE_PATH, $this->sampleExecutePayload());
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');

        $openApiPath = self::BASE_PATH . '/{executionId}/stream';
        $concretePath = self::BASE_PATH . '/' . $executionId . '/stream';
        $streamHeaders = $this->buildTenantHeaders('tenant-alpha', 'billing_admin', null, 'corr-stream-200', 'zed-stream-200');
        $streamHeaders['Accept'] = 'text/event-stream';

        $this->validatePsrRequest('GET', $concretePath, $streamHeaders);
        $response = $this->withHeaders($streamHeaders)->get($concretePath);
        $response->assertStatus(200);

        $contentType = (string) $response->headers->get('Content-Type', '');
        $this->assertStringContainsString('text/event-stream', $contentType);

        $this->validatePsrResponse($openApiPath, 'get', $response);

        $rawStream = $this->extractResponseBody($response);
        $frames = $this->parseSseFrames($rawStream);
        $this->assertNotEmpty($frames, 'Expected at least one SSE frame from the execution stream.');

        $cloudEventSchema = $this->loadCloudEventSchema();
        $this->assertSame(self::EVENT_TYPE, $cloudEventSchema['properties']['type']['const']);

        foreach ($frames as $frame) {
            $this->assertSame(self::EVENT_TYPE, $frame['event']);
            $decoded = json_decode($frame['data'], true, 512, JSON_THROW_ON_ERROR);
            $this->assertIsArray($decoded);
            $this->assertConformsToCloudEventSchema($decoded, $cloudEventSchema);
        }
    }

    private function runFeatureMigration(): void
    {
        if (Schema::connection('sqlite')->hasTable('invoise_rj_core_f01_state_f01')) {
            return;
        }

        $migrationFiles = glob(database_path('migrations/*invoise_rj_core_f01_state_f01*.php')) ?: [];
        sort($migrationFiles);

        $this->assertNotEmpty(
            $migrationFiles,
            'Expected migration file matching *invoise_rj_core_f01_state_f01*.php in database/migrations.'
        );

        foreach ($migrationFiles as $migrationFile) {
            $relativePath = ltrim(str_replace(base_path(), '', $migrationFile), DIRECTORY_SEPARATOR);
            $this->artisan('migrate', [
                '--path' => $relativePath,
                '--database' => 'sqlite',
                '--force' => true,
            ])->assertSuccessful();
        }
    }

    private function openApiSpecPath(): string
    {
        return base_path('openapi/r20-f01-ts-billing-metering-sidecar-api.yaml');
    }

    /**
     * @return array<string, mixed>
     */
    private function loadCloudEventSchema(): array
    {
        $schemaPath = base_path('openapi/events/' . self::EVENT_TYPE . '.json');
        $this->assertFileExists($schemaPath);

        $decoded = json_decode((string) file_get_contents($schemaPath), true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($decoded);

        return $decoded;
    }

    /**
     * @return array<string, string>
     */
    private function buildTenantHeaders(
        string $tenantId,
        string $actorRole,
        ?string $idempotencyKey = null,
        ?string $correlationId = null,
        ?string $zedToken = null
    ): array {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $actorRole,
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        if ($correlationId !== null) {
            $headers['X-Correlation-Id'] = $correlationId;
        }

        if ($zedToken !== null) {
            $headers['ZedToken'] = $zedToken;
        }

        return $headers;
    }

    /**
     * @return array<string, mixed>
     */
    private function sampleExecutePayload(): array
    {
        return [
            'schema_version' => self::SCHEMA_VERSION,
            'billing_period' => '2026-12',
            'currency' => 'USD',
            'metering_events' => [
                [
                    'event_id' => 'evt-contract-001',
                    'metric_key' => 'api_calls',
                    'quantity' => 150,
                    'unit_price_minor' => 25,
                    'tax_rate_bps' => 825,
                    'recorded_at' => '2026-12-15T10:00:00Z',
                ],
            ],
            'dag' => [
                'nodes' => [
                    [
                        'id' => 'ingest',
                        'type' => 'meter_ingest',
                        'config' => ['deduplicate' => true],
                    ],
                    [
                        'id' => 'rate',
                        'type' => 'rate_evaluate',
                        'config' => ['precision' => 'minor'],
                    ],
                ],
                'edges' => [
                    [
                        'from' => 'ingest',
                        'to' => 'rate',
                    ],
                ],
            ],
            'metadata' => [
                'source' => 'contract_test',
                'suite' => 'r20-f01',
            ],
        ];
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed>|null $jsonBody
     */
    private function validatePsrRequest(
        string $method,
        string $path,
        array $headers,
        ?array $jsonBody = null
    ): void {
        $psrHeaders = $headers;
        $body = null;

        if ($jsonBody !== null) {
            $psrHeaders['Content-Type'] = 'application/json';
            $body = json_encode($jsonBody, JSON_THROW_ON_ERROR);
        }

        $psrRequest = new ServerRequest(
            strtoupper($method),
            'http://localhost' . $path,
            $psrHeaders,
            $body
        );

        $this->requestValidator->validate($psrRequest);
    }

    private function validatePsrResponse(
        string $openApiPathTemplate,
        string $method,
        TestResponse $response
    ): void {
        $rawBody = $this->extractResponseBody($response);

        $psrResponse = new Psr7Response(
            $response->getStatusCode(),
            $response->headers->all(),
            $rawBody
        );

        $operation = new OperationAddress($openApiPathTemplate, strtolower($method));
        $this->responseValidator->validate($operation, $psrResponse);
    }

    private function extractResponseBody(TestResponse $response): string
    {
        if ($response->baseResponse instanceof StreamedResponse) {
            return (string) $response->streamedContent();
        }

        return (string) $response->getContent();
    }

    /**
     * @return array<int, array{event: string, data: string}>
     */
    private function parseSseFrames(string $rawStream): array
    {
        $normalized = str_replace("\r\n", "\n", $rawStream);
        $blocks = preg_split('/\n\n+/', trim($normalized)) ?: [];
        $frames = [];

        foreach ($blocks as $block) {
            $event = '';
            $dataLines = [];

            foreach (explode("\n", $block) as $line) {
                $trimmed = trim($line);
                if ($trimmed === '' || str_starts_with($trimmed, ':')) {
                    continue;
                }

                if (str_starts_with($trimmed, 'event:')) {
                    $event = trim(substr($trimmed, strlen('event:')));
                } elseif (str_starts_with($trimmed, 'data:')) {
                    $dataLines[] = trim(substr($trimmed, strlen('data:')));
                }
            }

            if ($dataLines !== []) {
                $frames[] = [
                    'event' => $event,
                    'data' => implode("\n", $dataLines),
                ];
            }
        }

        return $frames;
    }

    /**
     * @param array<string, mixed> $event
     * @param array<string, mixed> $schema
     */
    private function assertConformsToCloudEventSchema(array $event, array $schema): void
    {
        foreach ($schema['required'] as $requiredField) {
            $this->assertArrayHasKey(
                $requiredField,
                $event,
                sprintf('CloudEvent frame is missing required field "%s".', $requiredField)
            );
        }

        $props = $schema['properties'];
        $this->assertSame($props['specversion']['const'], $event['specversion']);
        $this->assertIsString($event['id']);
        $this->assertNotSame('', $event['id']);
        $this->assertIsString($event['source']);
        $this->assertNotSame('', $event['source']);
        $this->assertSame($props['type']['const'], $event['type']);

        if (array_key_exists('datacontenttype', $event) && $event['datacontenttype'] !== null) {
            $this->assertSame($props['datacontenttype']['const'], $event['datacontenttype']);
        }

        if (array_key_exists('time', $event) && $event['time'] !== null) {
            $this->assertIsString($event['time']);
            $parsedTime = DateTimeImmutable::createFromFormat(DateTimeInterface::RFC3339_EXTENDED, $event['time'])
                ?: DateTimeImmutable::createFromFormat(DateTimeInterface::RFC3339, $event['time']);
            $this->assertNotFalse($parsedTime, 'CloudEvent "time" must be a valid RFC 3339 date-time string.');
        }

        $this->assertIsArray($event['data']);
        foreach ($props['data']['required'] as $requiredDataField) {
            $this->assertArrayHasKey(
                $requiredDataField,
                $event['data'],
                sprintf('CloudEvent data payload is missing required field "%s".', $requiredDataField)
            );
            $this->assertIsString($event['data'][$requiredDataField]);
            $this->assertNotSame('', $event['data'][$requiredDataField]);
        }

        if (array_key_exists('schema_version', $event['data'])) {
            $this->assertSame(self::SCHEMA_VERSION, $event['data']['schema_version']);
        }

        if (array_key_exists('error_envelope', $event['data']) && $event['data']['error_envelope'] !== null) {
            $envelope = $event['data']['error_envelope'];
            $this->assertIsArray($envelope);
            $this->assertSame('OWN20_PROVIDER_UNAVAILABLE', $envelope['code'] ?? null);
            $this->assertIsBool($envelope['retryable'] ?? null);
            $this->assertIsBool($envelope['degraded_fallback_used'] ?? null);
            $this->assertIsString($envelope['correlation_id'] ?? null);
        }
    }
}
