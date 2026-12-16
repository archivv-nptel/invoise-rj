<?php

declare(strict_types=1);

namespace Tests\Contract;

use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;
use League\OpenAPIValidation\PSR7\OperationAddress;
use League\OpenAPIValidation\PSR7\ResponseValidator;
use League\OpenAPIValidation\PSR7\ValidatorBuilder;
use Nyholm\Psr7\Factory\Psr17Factory;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\Yaml\Yaml;
use Tests\TestCase;

class R26CrmSyncContractTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync';
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const FEATURE_ID = 'R20-F04';
    private const EVENT_TYPE = 'com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1';
    private const EVENT_SOURCE = '/invoise_rj/core/r26/r20-f04';
    private const MIGRATION_REL_PATH = 'database/migrations/2026_12_16_000003_create_invoise_rj_core_f04_state_f04_table.php';
    private const OPENAPI_REL_PATH = 'openapi/r20-f04-r26-crm-deal-to-invoice-auto-sync.yaml';
    private const CLOUDEVENT_SCHEMA_REL_PATH = 'openapi/events/com.meridian.r20.r26_crm_deal_to_invoice_auto_sync.v1.json';

    private ResponseValidator $responseValidator;

    private Psr17Factory $psr17Factory;

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'database.default' => 'sqlite',
            'database.connections.sqlite.driver' => 'sqlite',
            'database.connections.sqlite.database' => ':memory:',
            'database.connections.sqlite.prefix' => '',
            'cache.default' => 'array',
            'queue.default' => 'sync',
        ]);

        DB::purge('sqlite');
        DB::reconnect('sqlite');
        DB::setDefaultConnection('sqlite');

        $migrationFile = base_path(self::MIGRATION_REL_PATH);
        $this->assertFileExists($migrationFile, 'F04 migration file must exist.');

        $migration = require $migrationFile;
        if (is_object($migration) && method_exists($migration, 'up')) {
            $migration->up();
        }

        $this->psr17Factory = new Psr17Factory();
        $this->responseValidator = (new ValidatorBuilder())
            ->fromYamlFile(base_path(self::OPENAPI_REL_PATH))
            ->getResponseValidator();
    }

    public function testOpenApiYamlAndCloudEventsJsonSchemaAreValid(): void
    {
        $openApiPath = base_path(self::OPENAPI_REL_PATH);
        $this->assertFileExists($openApiPath);

        $spec = Yaml::parseFile($openApiPath);
        $this->assertIsArray($spec);
        $this->assertSame('3.0.3', $spec['openapi'] ?? null);
        $this->assertSame(self::SCHEMA_VERSION, $spec['info']['x-schema-version'] ?? null);
        $this->assertSame(self::FEATURE_ID, $spec['info']['x-feature-id'] ?? null);
        $this->assertArrayHasKey(self::BASE_URI, $spec['paths']);
        $this->assertArrayHasKey(self::BASE_URI . '/webhook', $spec['paths']);
        $this->assertArrayHasKey(self::BASE_URI . '/healthz', $spec['paths']);
        $this->assertArrayHasKey(self::BASE_URI . '/{executionId}', $spec['paths']);
        $this->assertArrayHasKey(self::BASE_URI . '/{executionId}/transition', $spec['paths']);
        $this->assertArrayHasKey(self::BASE_URI . '/{executionId}/stream', $spec['paths']);

        $eventSchemaPath = base_path(self::CLOUDEVENT_SCHEMA_REL_PATH);
        $this->assertFileExists($eventSchemaPath);

        $eventSchema = json_decode((string) file_get_contents($eventSchemaPath), true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame('https://json-schema.org/draft/2020-12/schema', $eventSchema['$schema'] ?? null);
        $this->assertSame('1.0', $eventSchema['properties']['specversion']['const'] ?? null);
        $this->assertSame(self::EVENT_TYPE, $eventSchema['properties']['type']['const'] ?? null);
        $this->assertSame(self::EVENT_SOURCE, $eventSchema['properties']['source']['const'] ?? null);
        $this->assertSame('application/json', $eventSchema['properties']['datacontenttype']['const'] ?? null);
        $this->assertSame(self::SCHEMA_VERSION, $eventSchema['properties']['schemaversion']['const'] ?? null);

        $requiredDataFields = $eventSchema['properties']['data']['required'] ?? [];
        foreach ([
            'feature_id',
            'canonical_owner',
            'execution_id',
            'tenant_id',
            'status',
            'audit_checksum',
            'correlation_id',
            'degraded_fallback_used',
        ] as $field) {
            $this->assertContains($field, $requiredDataFields);
        }
    }

    public function testHealthzEndpointMatchesOpenApiContract(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200);
        $this->assertMatchesOpenApiResponse(self::BASE_URI . '/healthz', 'get', $response);
    }

    public function testExecuteCreateReplayConflictInvalidAndDegradedFallback(): void
    {
        $tenantId = 'tenant-r20-f04-alpha';
        $idempotencyKey = 'idem-r20-f04-create-001';
        $headers = $this->tenantHeaders($tenantId, $idempotencyKey);

        $payload = [
            'schema_version' => self::SCHEMA_VERSION,
            'tenant_id' => $tenantId,
            'idempotency_key' => $idempotencyKey,
            'deal_id' => 'deal-crm-1001',
            'crm_provider' => 'hubspot',
            'deal_name' => 'Enterprise Annual Renewal',
            'deal_stage' => 'closed_won',
            'amount' => 14500.00,
            'currency' => 'USD',
            'customer_name' => 'Acme Holdings',
            'customer_email' => 'billing@acme.example.com',
        ];

        $createResponse = $this->postJson(self::BASE_URI, $payload, $headers);
        $createResponse->assertStatus(201);
        $this->assertMatchesOpenApiResponse(self::BASE_URI, 'post', $createResponse);
        $createJson = $createResponse->json();
        $this->assertSame(self::SCHEMA_VERSION, $createJson['schema_version']);
        $this->assertSame(self::FEATURE_ID, $createJson['feature_id']);
        $this->assertFalse($createJson['replayed']);

        $replayResponse = $this->postJson(self::BASE_URI, $payload, $headers);
        $replayResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse(self::BASE_URI, 'post', $replayResponse);
        $replayJson = $replayResponse->json();
        $this->assertSame($createJson['execution_id'], $replayJson['execution_id']);
        $this->assertTrue($replayJson['replayed']);

        $conflictPayload = $payload;
        $conflictPayload['amount'] = 99999.00;
        $conflictResponse = $this->postJson(self::BASE_URI, $conflictPayload, $headers);
        $conflictResponse->assertStatus(409);
        $this->assertMatchesOpenApiResponse(self::BASE_URI, 'post', $conflictResponse);

        $invalidResponse = $this->postJson(
            self::BASE_URI,
            [
                'schema_version' => self::SCHEMA_VERSION,
                'tenant_id' => '',
                'amount' => -50,
            ],
            $this->tenantHeaders($tenantId, 'idem-r20-f04-invalid-001')
        );
        $invalidResponse->assertStatus(422);
        $this->assertMatchesOpenApiResponse(self::BASE_URI, 'post', $invalidResponse);

        $degradedKey = 'idem-r20-f04-degraded-001';
        $degradedPayload = [
            'schema_version' => self::SCHEMA_VERSION,
            'tenant_id' => $tenantId,
            'idempotency_key' => $degradedKey,
            'deal_id' => 'deal-crm-1002',
            'crm_provider' => 'salesforce',
            'deal_name' => 'Degraded Fallback Sync Deal',
            'deal_stage' => 'closed_won',
            'amount' => 3200.00,
            'currency' => 'USD',
            'customer_name' => 'Beta Corp',
            'customer_email' => 'ap@beta.example.com',
            'simulate_provider_unavailable' => true,
        ];

        $degradedResponse = $this->postJson(
            self::BASE_URI,
            $degradedPayload,
            array_merge(
                $this->tenantHeaders($tenantId, $degradedKey),
                ['X-Simulate-Provider-Unavailable' => 'true']
            )
        );
        $degradedResponse->assertStatus(201);
        $this->assertMatchesOpenApiResponse(self::BASE_URI, 'post', $degradedResponse);
        $degradedJson = $degradedResponse->json();
        $this->assertTrue($degradedJson['degraded_fallback_used']);
        $this->assertStringContainsString(
            'OWN20_PROVIDER_UNAVAILABLE',
            json_encode($degradedJson, JSON_THROW_ON_ERROR)
        );
    }

    public function testShowIdorProtectionTransitionAndSseCloudEventsStream(): void
    {
        $ownerTenant = 'tenant-r20-f04-owner';
        $attackerTenant = 'tenant-r20-f04-other';
        $idempotencyKey = 'idem-r20-f04-lifecycle-001';

        $createResponse = $this->postJson(
            self::BASE_URI,
            [
                'schema_version' => self::SCHEMA_VERSION,
                'tenant_id' => $ownerTenant,
                'idempotency_key' => $idempotencyKey,
                'deal_id' => 'deal-crm-2001',
                'crm_provider' => 'pipedrive',
                'deal_name' => 'Q4 Platform Expansion',
                'deal_stage' => 'closed_won',
                'amount' => 8900.00,
                'currency' => 'USD',
                'customer_name' => 'Gamma Labs',
                'customer_email' => 'finance@gamma.example.com',
            ],
            $this->tenantHeaders($ownerTenant, $idempotencyKey)
        );
        $createResponse->assertStatus(201);
        $executionId = (string) $createResponse->json('execution_id');
        $currentVersion = (int) $createResponse->json('version');

        $showResponse = $this->getJson(
            self::BASE_URI . '/' . $executionId,
            $this->tenantHeaders($ownerTenant)
        );
        $showResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse(self::BASE_URI . '/{executionId}', 'get', $showResponse);
        $this->assertSame($executionId, $showResponse->json('execution_id'));

        $idorResponse = $this->getJson(
            self::BASE_URI . '/' . $executionId,
            $this->tenantHeaders($attackerTenant)
        );
        $idorResponse->assertStatus(403);
        $this->assertMatchesOpenApiResponse(self::BASE_URI . '/{executionId}', 'get', $idorResponse);

        $transitionResponse = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'tenant_id' => $ownerTenant,
                'target_status' => 'completed',
                'to_status' => 'completed',
                'status' => 'completed',
                'expected_version' => $currentVersion,
                'reason' => 'Invoice synced and finalized',
            ],
            $this->tenantHeaders($ownerTenant)
        );
        $transitionResponse->assertStatus(200);
        $this->assertMatchesOpenApiResponse(
            self::BASE_URI . '/{executionId}/transition',
            'post',
            $transitionResponse
        );
        $this->assertGreaterThan($currentVersion, (int) $transitionResponse->json('version'));

        $streamResponse = $this->get(
            self::BASE_URI . '/' . $executionId . '/stream',
            array_merge(
                $this->tenantHeaders($ownerTenant),
                ['Accept' => 'text/event-stream']
            )
        );
        $streamResponse->assertStatus(200);
        $this->assertStringContainsString(
            'text/event-stream',
            (string) $streamResponse->headers->get('Content-Type')
        );
        $this->assertMatchesOpenApiResponse(self::BASE_URI . '/{executionId}/stream', 'get', $streamResponse);

        $streamBody = $this->extractResponseBody($streamResponse);
        $frames = $this->parseSseCloudEvents($streamBody);
        $this->assertNotEmpty($frames, 'SSE stream must emit at least one CloudEvents v1.0 frame.');

        foreach ($frames as $event) {
            $this->assertValidCloudEventV1($event);
        }
    }

    public function testWebhookRejectsInvalidSignatureAndAcceptsValidHmacSignature(): void
    {
        $tenantId = 'tenant-r20-f04-webhook';
        $webhookSecret = (string) (
            config('services.r26_crm_sync.webhook_secret')
            ?? (config('r26_crm_sync.webhook_secret') ?: null)
            ?? (env('R26_CRM_SYNC_WEBHOOK_SECRET') ?: 'r26-crm-sync-test-secret')
        );

        config([
            'services.r26_crm_sync.webhook_secret' => $webhookSecret,
            'r26_crm_sync.webhook_secret' => $webhookSecret,
        ]);

        $payload = [
            'schema_version' => self::SCHEMA_VERSION,
            'tenant_id' => $tenantId,
            'idempotency_key' => 'idem-r20-f04-webhook-001',
            'event_id' => 'evt-crm-9001',
            'event_type' => 'deal.closed_won',
            'crm_provider' => 'hubspot',
            'deal_id' => 'deal-crm-9001',
            'deal_name' => 'Webhook Triggered Deal',
            'deal_stage' => 'closed_won',
            'amount' => 4200.00,
            'currency' => 'USD',
            'customer_name' => 'Delta Systems',
            'customer_email' => 'billing@delta.example.com',
        ];
        $rawBody = json_encode($payload, JSON_THROW_ON_ERROR);

        $invalidSigResponse = $this->call(
            'POST',
            self::BASE_URI . '/webhook',
            [],
            [],
            [],
            $this->serverHeaders(array_merge(
                $this->tenantHeaders($tenantId, 'idem-r20-f04-webhook-invalid'),
                [
                    'Content-Type' => 'application/json',
                    'Accept' => 'application/json',
                    'X-Webhook-Signature' => 'sha256=invalid-signature-hex',
                    'X-Signature-256' => 'sha256=invalid-signature-hex',
                ]
            )),
            $rawBody
        );
        $invalidSigResponse->assertStatus(401);
        $this->assertMatchesOpenApiResponse(self::BASE_URI . '/webhook', 'post', $invalidSigResponse);

        $hmacHex = hash_hmac('sha256', $rawBody, $webhookSecret);
        $validSigResponse = $this->call(
            'POST',
            self::BASE_URI . '/webhook',
            [],
            [],
            [],
            $this->serverHeaders(array_merge(
                $this->tenantHeaders($tenantId, 'idem-r20-f04-webhook-001'),
                [
                    'Content-Type' => 'application/json',
                    'Accept' => 'application/json',
                    'X-Webhook-Signature' => 'sha256=' . $hmacHex,
                    'X-Signature-256' => 'sha256=' . $hmacHex,
                ]
            )),
            $rawBody
        );
        $validSigResponse->assertStatus(201);
        $this->assertMatchesOpenApiResponse(self::BASE_URI . '/webhook', 'post', $validSigResponse);
        $this->assertSame(self::FEATURE_ID, $validSigResponse->json('feature_id'));
    }

    /**
     * @return array<string, string>
     */
    private function tenantHeaders(string $tenantId, ?string $idempotencyKey = null): array
    {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => 'crm_sync_operator',
            'X-Correlation-Id' => 'corr-' . $tenantId,
            'Accept' => 'application/json',
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    /**
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function serverHeaders(array $headers): array
    {
        $server = [];
        foreach ($headers as $name => $value) {
            $normalized = strtoupper(str_replace('-', '_', $name));
            if ($normalized === 'CONTENT_TYPE') {
                $server['CONTENT_TYPE'] = $value;
            } else {
                $server['HTTP_' . $normalized] = $value;
            }
        }

        return $server;
    }

    private function assertMatchesOpenApiResponse(
        string $pathTemplate,
        string $method,
        TestResponse $response
    ): void {
        $psrResponse = $this->psr17Factory->createResponse($response->getStatusCode());

        foreach ($response->headers->all() as $headerName => $values) {
            foreach ($values as $value) {
                if ($value !== null) {
                    $psrResponse = $psrResponse->withAddedHeader($headerName, (string) $value);
                }
            }
        }

        $body = $this->extractResponseBody($response);
        $psrResponse = $psrResponse->withBody($this->psr17Factory->createStream($body));

        $this->responseValidator->validate(
            new OperationAddress($pathTemplate, strtolower($method)),
            $psrResponse
        );
    }

    private function extractResponseBody(TestResponse $response): string
    {
        if ($response->baseResponse instanceof StreamedResponse) {
            return $response->streamedContent();
        }

        $content = $response->getContent();

        return $content === false ? '' : $content;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function parseSseCloudEvents(string $streamBody): array
    {
        $events = [];
        $blocks = preg_split('/\r?\n\r?\n/', trim($streamBody)) ?: [];

        foreach ($blocks as $block) {
            $dataLines = [];
            foreach (preg_split('/\r?\n/', $block) ?: [] as $line) {
                if (str_starts_with($line, 'data:')) {
                    $dataLines[] = ltrim(substr($line, 5), ' ');
                }
            }

            if ($dataLines === []) {
                continue;
            }

            $decoded = json_decode(implode("\n", $dataLines), true, 512, JSON_THROW_ON_ERROR);
            if (is_array($decoded)) {
                $events[] = $decoded;
            }
        }

        return $events;
    }

    /**
     * @param array<string, mixed> $event
     */
    private function assertValidCloudEventV1(array $event): void
    {
        $this->assertSame('1.0', $event['specversion'] ?? null);
        $this->assertNotEmpty($event['id'] ?? null);
        $this->assertSame(self::EVENT_SOURCE, $event['source'] ?? null);
        $this->assertSame(self::EVENT_TYPE, $event['type'] ?? null);
        $this->assertSame('application/json', $event['datacontenttype'] ?? null);
        $this->assertSame(self::SCHEMA_VERSION, $event['schemaversion'] ?? null);
        $this->assertNotEmpty($event['time'] ?? null);
        $this->assertIsArray($event['data'] ?? null);

        $data = $event['data'];
        $this->assertSame(self::FEATURE_ID, $data['feature_id'] ?? null);
        $this->assertNotEmpty($data['canonical_owner'] ?? null);
        $this->assertNotEmpty($data['execution_id'] ?? null);
        $this->assertNotEmpty($data['tenant_id'] ?? null);
        $this->assertNotEmpty($data['status'] ?? null);
        $this->assertNotEmpty($data['audit_checksum'] ?? null);
        $this->assertNotEmpty($data['correlation_id'] ?? null);
        $this->assertIsBool($data['degraded_fallback_used'] ?? null);
    }
}
