<?php

declare(strict_types=1);

namespace Tests\Contract;

use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use League\OpenAPIValidation\PSR7\OperationAddress;
use League\OpenAPIValidation\PSR7\ResponseValidator;
use League\OpenAPIValidation\PSR7\ServerRequestValidator;
use League\OpenAPIValidation\PSR7\ValidatorBuilder;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Tests\TestCase;

final class ClientPaymentPortalContractTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/client-self-service-payment-portals';
    private const MIGRATION_PATH = 'database/migrations/2026_12_16_000004_create_invoise_rj_core_f05_state_f05_table.php';
    private const OPENAPI_PATH = 'openapi/r20-f05-client-self-service-payment-portals.yaml';
    private const PROTO_PATH = 'openapi/proto/r20_f05_client_payment_portal.proto';
    private const CLOUDEVENT_SCHEMA_PATH = 'openapi/events/com.meridian.r20.client_self_service_payment_portals.v1.json';

    private const EXPECTED_ENVELOPE_KEYS = [
        'schema_version',
        'feature_id',
        'canonical_owner',
        'execution_id',
        'tenant_id',
        'idempotency_key',
        'status',
        'version',
        'previous_checksum',
        'audit_checksum',
        'correlation_id',
        'zed_token',
        'degraded_fallback_used',
        'replayed',
        'error_envelope',
        'provider_unavailable',
        'data',
    ];

    private ServerRequestValidator $requestValidator;
    private ResponseValidator $responseValidator;
    private Psr17Factory $psr17Factory;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
            'foreign_key_constraints' => true,
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->artisan('migrate', [
            '--database' => 'sqlite',
            '--path' => self::MIGRATION_PATH,
            '--force' => true,
        ])->assertSuccessful();

        $builder = (new ValidatorBuilder())->fromYamlFile(base_path(self::OPENAPI_PATH));
        $this->requestValidator = $builder->getServerRequestValidator();
        $this->responseValidator = $builder->getResponseValidator();
        $this->psr17Factory = new Psr17Factory();
    }

    /**
     * @return array<string, string>
     */
    private function tenantHeaders(
        string $tenantId = 'tenant-r20-f05-alpha',
        ?string $idempotencyKey = null,
        string $actorRole = 'portal_operator',
        ?string $zedToken = null,
        ?string $correlationId = 'corr-r20-f05-contract-001',
    ): array {
        $headers = [
            'Accept' => 'application/json',
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $actorRole,
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        if ($zedToken !== null) {
            $headers['X-Zed-Token'] = $zedToken;
        }

        if ($correlationId !== null) {
            $headers['X-Correlation-Id'] = $correlationId;
        }

        return $headers;
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function executePayload(array $overrides = []): array
    {
        return array_merge([
            'schema_version' => 'internal.core.v1',
            'portal_session_id' => 'psess_r20_f05_001',
            'invoice_id' => 'inv_r20_f05_1001',
            'client_id' => 'cli_r20_f05_501',
            'amount' => 149.95,
            'currency' => 'USD',
            'payment_method' => 'card',
            'metadata' => [
                'channel' => 'self_service_portal',
                'locale' => 'en-US',
            ],
        ], $overrides);
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed>|null $payload
     */
    private function validateRequestContract(string $method, string $uri, array $headers, ?array $payload = null): void
    {
        $request = $this->psr17Factory->createServerRequest(strtoupper($method), 'http://localhost' . $uri);

        foreach ($headers as $name => $value) {
            $request = $request->withHeader($name, $value);
        }

        if ($payload !== null) {
            $request = $request
                ->withHeader('Content-Type', 'application/json')
                ->withBody($this->psr17Factory->createStream(json_encode($payload, JSON_THROW_ON_ERROR)));
        }

        $this->requestValidator->validate($request);
    }

    private function validateResponseContract(string $method, string $pathTemplate, TestResponse $response): void
    {
        $psrResponse = $this->toPsrResponse($response);
        $this->responseValidator->validate(
            new OperationAddress($pathTemplate, strtolower($method)),
            $psrResponse
        );
    }

    private function toPsrResponse(TestResponse $response): ResponseInterface
    {
        $content = $response->baseResponse instanceof StreamedResponse
            ? $response->streamedContent()
            : (string) $response->getContent();

        $psrResponse = $this->psr17Factory
            ->createResponse($response->getStatusCode())
            ->withBody($this->psr17Factory->createStream($content));

        foreach ($response->headers->allPreserveCaseWithoutCookies() as $name => $values) {
            foreach ($values as $value) {
                $psrResponse = $psrResponse->withAddedHeader($name, $value);
            }
        }

        return $psrResponse;
    }

    private function assertEnvelopeKeys(TestResponse $response): void
    {
        $json = $response->json();
        $this->assertIsArray($json);

        foreach (self::EXPECTED_ENVELOPE_KEYS as $key) {
            $this->assertArrayHasKey($key, $json, "Missing expected envelope key: {$key}");
        }
    }

    public function test_healthz_returns_200_and_matches_openapi_contract(): void
    {
        $uri = self::BASE_URI . '/healthz';
        $headers = [
            'Accept' => 'application/json',
            'X-Correlation-Id' => 'corr-r20-f05-healthz',
        ];

        $this->validateRequestContract('GET', $uri, $headers);

        $response = $this->withHeaders($headers)->getJson($uri);
        $response->assertStatus(200);

        $this->validateResponseContract('GET', $uri, $response);
    }

    public function test_execute_returns_201_and_matches_openapi_contract(): void
    {
        $headers = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-exec-201');
        $payload = $this->executePayload();

        $this->validateRequestContract('POST', self::BASE_URI, $headers, $payload);

        $response = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $response->assertStatus(201);

        $this->assertEnvelopeKeys($response);
        $this->assertSame('internal.core.v1', $response->json('schema_version'));
        $this->assertSame('tenant-r20-f05-alpha', $response->json('tenant_id'));
        $this->assertSame('idem-r20-f05-exec-201', $response->json('idempotency_key'));
        $this->assertFalse((bool) $response->json('replayed'));
        $this->assertFalse((bool) $response->json('degraded_fallback_used'));
        $this->assertFalse((bool) $response->json('provider_unavailable'));

        $this->validateResponseContract('POST', self::BASE_URI, $response);
    }

    public function test_execute_replay_returns_200_with_same_execution_id(): void
    {
        $headers = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-replay-200');
        $payload = $this->executePayload(['portal_session_id' => 'psess_r20_f05_replay']);

        $first = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $first->assertStatus(201);

        $second = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $second->assertStatus(200);

        $this->assertEnvelopeKeys($second);
        $this->assertSame($first->json('execution_id'), $second->json('execution_id'));
        $this->assertTrue((bool) $second->json('replayed'));

        $this->validateResponseContract('POST', self::BASE_URI, $second);
    }

    public function test_execute_conflict_returns_409_on_idempotency_key_payload_mismatch(): void
    {
        $headers = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-conflict-409');

        $first = $this->withHeaders($headers)->postJson(
            self::BASE_URI,
            $this->executePayload(['portal_session_id' => 'psess_r20_f05_conflict', 'amount' => 100.00])
        );
        $first->assertStatus(201);

        $conflict = $this->withHeaders($headers)->postJson(
            self::BASE_URI,
            $this->executePayload(['portal_session_id' => 'psess_r20_f05_conflict', 'amount' => 250.00])
        );
        $conflict->assertStatus(409);

        $this->validateResponseContract('POST', self::BASE_URI, $conflict);
    }

    public function test_execute_invalid_payload_returns_422(): void
    {
        $headers = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-invalid-422');
        $invalidPayload = [
            'schema_version' => 'invalid.v0',
            'amount' => -10,
        ];

        $response = $this->withHeaders($headers)->postJson(self::BASE_URI, $invalidPayload);
        $response->assertStatus(422);

        $this->validateResponseContract('POST', self::BASE_URI, $response);
    }

    public function test_execute_degraded_fallback_returns_201_with_own20_provider_unavailable(): void
    {
        $headers = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-degraded-201');
        $headers['X-Simulate-Provider-Unavailable'] = '1';

        $payload = $this->executePayload([
            'portal_session_id' => 'psess_r20_f05_degraded',
            'metadata' => [
                'simulate_provider_unavailable' => true,
                'provider_unavailable' => true,
            ],
        ]);

        $this->validateRequestContract('POST', self::BASE_URI, $headers, $payload);

        $response = $this->withHeaders($headers)->postJson(self::BASE_URI, $payload);
        $response->assertStatus(201);

        $this->assertEnvelopeKeys($response);
        $this->assertTrue((bool) $response->json('degraded_fallback_used'));
        $this->assertTrue((bool) $response->json('provider_unavailable'));
        $this->assertStringContainsString('OWN20_PROVIDER_UNAVAILABLE', (string) $response->getContent());

        $this->validateResponseContract('POST', self::BASE_URI, $response);
    }

    public function test_show_returns_200_and_blocks_cross_tenant_idor_with_403(): void
    {
        $createHeaders = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-show-200');
        $created = $this->withHeaders($createHeaders)->postJson(
            self::BASE_URI,
            $this->executePayload(['portal_session_id' => 'psess_r20_f05_show'])
        );
        $created->assertStatus(201);

        $executionId = (string) $created->json('execution_id');
        $showUri = self::BASE_URI . '/' . $executionId;

        $readHeaders = $this->tenantHeaders('tenant-r20-f05-alpha', null, 'viewer');
        $this->validateRequestContract('GET', $showUri, $readHeaders);

        $showResponse = $this->withHeaders($readHeaders)->getJson($showUri);
        $showResponse->assertStatus(200);
        $this->assertEnvelopeKeys($showResponse);
        $this->assertSame($executionId, $showResponse->json('execution_id'));
        $this->validateResponseContract('GET', self::BASE_URI . '/{executionId}', $showResponse);

        $idorHeaders = $this->tenantHeaders('tenant-r20-f05-beta', null, 'viewer');
        $idorResponse = $this->withHeaders($idorHeaders)->getJson($showUri);
        $idorResponse->assertStatus(403);
        $this->validateResponseContract('GET', self::BASE_URI . '/{executionId}', $idorResponse);
    }

    public function test_transition_returns_200_and_increments_version(): void
    {
        $createHeaders = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-transition-create');
        $created = $this->withHeaders($createHeaders)->postJson(
            self::BASE_URI,
            $this->executePayload(['portal_session_id' => 'psess_r20_f05_transition'])
        );
        $created->assertStatus(201);

        $executionId = (string) $created->json('execution_id');
        $initialVersion = (int) $created->json('version');
        $transitionUri = self::BASE_URI . '/' . $executionId . '/transition';

        $transitionHeaders = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-transition-200', 'portal_operator');
        $transitionPayload = [
            'schema_version' => 'internal.core.v1',
            'target_status' => 'PAYMENT_INITIATED',
            'expected_version' => $initialVersion,
            'reason' => 'Client initiated card payment via self-service portal.',
        ];

        $this->validateRequestContract('POST', $transitionUri, $transitionHeaders, $transitionPayload);

        $transitionResponse = $this->withHeaders($transitionHeaders)->postJson($transitionUri, $transitionPayload);
        $transitionResponse->assertStatus(200);

        $this->assertEnvelopeKeys($transitionResponse);
        $this->assertSame('PAYMENT_INITIATED', $transitionResponse->json('status'));
        $this->assertSame($initialVersion + 1, (int) $transitionResponse->json('version'));

        $this->validateResponseContract('POST', self::BASE_URI . '/{executionId}/transition', $transitionResponse);
    }

    public function test_stream_emits_sse_cloudevents_v1_payload(): void
    {
        $schemaPath = base_path(self::CLOUDEVENT_SCHEMA_PATH);
        $this->assertFileExists($schemaPath);
        $decodedSchema = json_decode((string) file_get_contents($schemaPath), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('https://json-schema.org/draft/2020-12/schema', $decodedSchema['$schema'] ?? null);

        $createHeaders = $this->tenantHeaders('tenant-r20-f05-alpha', 'idem-r20-f05-stream-create');
        $created = $this->withHeaders($createHeaders)->postJson(
            self::BASE_URI,
            $this->executePayload(['portal_session_id' => 'psess_r20_f05_stream'])
        );
        $created->assertStatus(201);

        $executionId = (string) $created->json('execution_id');
        $streamUri = self::BASE_URI . '/' . $executionId . '/stream';

        $streamHeaders = $this->tenantHeaders('tenant-r20-f05-alpha', null, 'viewer');
        $streamHeaders['Accept'] = 'text/event-stream';

        $this->validateRequestContract('GET', $streamUri, $streamHeaders);

        $streamResponse = $this->withHeaders($streamHeaders)->get($streamUri);
        $streamResponse->assertStatus(200);
        $this->assertStringContainsString('text/event-stream', (string) $streamResponse->headers->get('Content-Type'));

        $this->validateResponseContract('GET', self::BASE_URI . '/{executionId}/stream', $streamResponse);

        $rawStream = $streamResponse->baseResponse instanceof StreamedResponse
            ? $streamResponse->streamedContent()
            : (string) $streamResponse->getContent();

        $this->assertNotSame('', trim($rawStream));

        $eventDataLine = null;
        foreach (preg_split('/\r?\n/', $rawStream) ?: [] as $line) {
            if (str_starts_with($line, 'data:')) {
                $eventDataLine = trim(substr($line, 5));
                break;
            }
        }

        $this->assertNotNull($eventDataLine, 'SSE stream must contain at least one CloudEvents data frame.');
        $cloudEvent = json_decode($eventDataLine, true, 512, JSON_THROW_ON_ERROR);

        $this->assertSame('1.0', $cloudEvent['specversion'] ?? null);
        $this->assertSame('com.meridian.r20.client_self_service_payment_portals.v1', $cloudEvent['type'] ?? null);
        $this->assertSame('/invoise_rj/core/client/r20-f05', $cloudEvent['source'] ?? null);
        $this->assertSame('internal.core.v1', $cloudEvent['schemaversion'] ?? null);
        $this->assertIsArray($cloudEvent['data'] ?? null);
    }

    public function test_grpc_proto_contract_file_exists_and_declares_required_rpcs(): void
    {
        $protoPath = base_path(self::PROTO_PATH);
        $this->assertFileExists($protoPath);

        $protoContent = (string) file_get_contents($protoPath);
        $this->assertStringContainsString('syntax = "proto3";', $protoContent);
        $this->assertStringContainsString('package meridian.r20.f05.clientpaymentportal.v1;', $protoContent);
        $this->assertStringContainsString(
            'rpc VerifyPortalPolicy(VerifyPortalPolicyRequest) returns (VerifyPortalPolicyResponse);',
            $protoContent
        );
        $this->assertStringContainsString(
            'rpc HealthCheck(HealthCheckRequest) returns (HealthCheckResponse);',
            $protoContent
        );
    }
}
