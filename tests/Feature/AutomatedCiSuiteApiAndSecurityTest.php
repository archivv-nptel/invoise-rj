<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Providers\AutomatedCiSuiteServiceProvider;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteAdapter;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteSchema;
use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteService;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use RuntimeException;
use Tests\TestCase;

final class AutomatedCiSuiteApiAndSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/automated-contract-load-regression-ci-suite';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $this->app->register(AutomatedCiSuiteServiceProvider::class);

        /** @var Migration $migration */
        $migration = require base_path('database/migrations/2026_12_18_000015_create_invoise_rj_ci_quality_snapshots_f15_table.php');
        $migration->down();
        $migration->up();
    }

    public function testHealthzReturnsOkWithCoreUniqueMetadata(): void
    {
        $response = $this->getJson(self::BASE_URI . '/healthz');

        $response->assertStatus(200)
            ->assertJsonPath('status', 'ok')
            ->assertJsonPath('feature', 'R20-F15')
            ->assertJsonPath('contract', AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_ID)
            ->assertJsonPath('schema', AutomatedContractLoadRegressionCiSuiteSchema::CONTRACT_SCHEMA)
            ->assertJsonPath('runtime_sla_budget_seconds', 480);
    }

    public function testRunIdempotencyReplayConflictAndGetById(): void
    {
        $payload = $this->samplePayload();
        $headers = [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f15:execute,r20:f15:read',
            'Idempotency-Key' => 'idem-f15-001',
        ];

        $created = $this->postJson(self::BASE_URI . '/run', $payload, $headers);
        $created->assertStatus(201)
            ->assertJsonPath('replayed', false)
            ->assertJsonPath('tenant_id', 'tenant-alpha')
            ->assertJsonPath('status', 'passed')
            ->assertJsonPath('cloudevent.specversion', '1.0')
            ->assertJsonPath('cloudevent.type', AutomatedContractLoadRegressionCiSuiteSchema::CLOUDEVENT_TYPE)
            ->assertJsonPath('cloudevent.source', AutomatedContractLoadRegressionCiSuiteSchema::CLOUDEVENT_SOURCE)
            ->assertJsonPath('result.gate_passed', true)
            ->assertJsonPath('result.runtime_sla.within_sla', true)
            ->assertJsonPath('result.idor_fuzz.all_denied', true);

        $recordId = (string) $created->json('id');
        self::assertNotSame('', $recordId);

        // Replay with identical Idempotency-Key + identical payload -> 200
        $replayed = $this->postJson(self::BASE_URI . '/run', $payload, $headers);
        $replayed->assertStatus(200)
            ->assertJsonPath('replayed', true)
            ->assertJsonPath('id', $recordId)
            ->assertJsonPath('audit_checksum', $created->json('audit_checksum'));

        // Conflict with identical Idempotency-Key + different payload -> 409
        $modifiedPayload = $payload;
        $modifiedPayload['suite_name'] = 'invoise-ci-different-suite';
        $conflict = $this->postJson(self::BASE_URI . '/run', $modifiedPayload, $headers);
        $conflict->assertStatus(409);

        // Fetch by ID for owning tenant -> 200
        $fetched = $this->getJson(self::BASE_URI . '/' . $recordId, [
            'X-Tenant-Id' => 'tenant-alpha',
            'X-Tenant-Scopes' => 'r20:f15:read',
        ]);
        $fetched->assertStatus(200)
            ->assertJsonPath('id', $recordId)
            ->assertJsonPath('tenant_id', 'tenant-alpha')
            ->assertJsonPath('audit_checksum', $created->json('audit_checksum'));
    }

    public function testSchemaDriftDetectionFlagsBreakingChanges(): void
    {
        $payload = $this->samplePayload();
        $payload['baseline_schema'] = [
            'endpoints' => [
                '/invoices' => [
                    'POST' => [
                        'request' => [
                            'type' => 'object',
                            'required' => ['amount'],
                            'properties' => [
                                'amount' => ['type' => 'number'],
                            ],
                        ],
                        'response' => [
                            'type' => 'object',
                            'required' => ['id'],
                            'properties' => [
                                'id' => ['type' => 'string'],
                                'total' => ['type' => 'number'],
                            ],
                        ],
                    ],
                ],
            ],
        ];
        $payload['candidate_schema'] = [
            'endpoints' => [
                '/invoices' => [
                    'POST' => [
                        'request' => [
                            'type' => 'object',
                            'required' => ['amount'],
                            'properties' => [
                                'amount' => ['type' => 'integer'],
                            ],
                        ],
                        'response' => [
                            'type' => 'object',
                            'required' => ['id'],
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $response = $this->postJson(self::BASE_URI . '/run', $payload, [
            'X-Tenant-Id' => 'tenant-drift',
            'X-Tenant-Scopes' => 'r20:f15:execute',
            'Idempotency-Key' => 'idem-drift-001',
        ]);

        $response->assertStatus(201)
            ->assertJsonPath('status', 'failed')
            ->assertJsonPath('result.gate_passed', false)
            ->assertJsonPath('result.schema_drift.has_breaking_drift', true)
            ->assertJsonPath('result.schema_drift.drift_status', 'fail');

        self::assertGreaterThanOrEqual(2, (int) $response->json('result.schema_drift.breaking_count'));
    }

    public function testIdorFuzzingVerifiesHundredPercentDenialAndSlaBudget(): void
    {
        $payload = $this->samplePayload();
        $payload['idor_fuzz_config'] = [
            'target_tenants' => ['tenant-rival-1', 'tenant-rival-2'],
            'vector_count' => 16,
            'seed' => 'ci-idor-fuzz-seed-01',
        ];
        $payload['observed_runtime_seconds'] = 142.75;

        $response = $this->postJson(self::BASE_URI . '/run', $payload, [
            'X-Tenant-Id' => 'tenant-security',
            'X-Tenant-Scopes' => 'r20:f15:execute',
            'Idempotency-Key' => 'idem-idor-fuzz-001',
        ]);

        $response->assertStatus(201)
            ->assertJsonPath('result.idor_fuzz.total_vectors', 16)
            ->assertJsonPath('result.idor_fuzz.denied_count', 16)
            ->assertJsonPath('result.idor_fuzz.leaked_count', 0)
            ->assertJsonPath('result.idor_fuzz.denial_rate', 1)
            ->assertJsonPath('result.idor_fuzz.all_denied', true)
            ->assertJsonPath('result.runtime_sla.within_sla', true);
    }

    public function testCrossTenantIdorDeniedWith403(): void
    {
        $created = $this->postJson(self::BASE_URI . '/run', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-owner',
            'X-Tenant-Scopes' => 'r20:f15:execute',
            'Idempotency-Key' => 'idem-idor-owner-001',
        ]);
        $created->assertStatus(201);
        $recordId = (string) $created->json('id');

        $idorAttempt = $this->getJson(self::BASE_URI . '/' . $recordId, [
            'X-Tenant-Id' => 'tenant-attacker',
            'X-Tenant-Scopes' => 'r20:f15:read',
        ]);
        $idorAttempt->assertStatus(403)
            ->assertJsonPath('error.code', 'R20_F15_FORBIDDEN');
    }

    public function testMissingAndInvalidTenantRejected(): void
    {
        $missingTenant = $this->postJson(self::BASE_URI . '/run', $this->samplePayload(), [
            'X-Tenant-Scopes' => 'r20:f15:execute',
            'Idempotency-Key' => 'idem-missing-tenant',
        ]);
        $missingTenant->assertStatus(401);

        $invalidTenant = $this->postJson(self::BASE_URI . '/run', $this->samplePayload(), [
            'X-Tenant-Id' => '../invalid tenant!',
            'X-Tenant-Scopes' => 'r20:f15:execute',
            'Idempotency-Key' => 'idem-invalid-tenant',
        ]);
        $invalidTenant->assertStatus(422);
    }

    public function testReadOnlyScopeCannotExecuteRun(): void
    {
        $response = $this->postJson(self::BASE_URI . '/run', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-readonly',
            'X-Tenant-Scopes' => 'r20:f15:read',
            'Idempotency-Key' => 'idem-readonly-001',
        ]);

        $response->assertStatus(403)
            ->assertJsonPath('error.code', 'R20_F15_FORBIDDEN');
    }

    public function testDegradedFallbackExecutesUnder500msWhenBrokerUnavailable(): void
    {
        $failingAdapter = new AutomatedContractLoadRegressionCiSuiteAdapter(
            standaloneMode: false,
            brokerEndpoint: 'https://pact-broker.example.com/v1/snapshots',
            failureThreshold: 1,
            transport: static function (): array {
                throw new RuntimeException('simulated upstream broker outage');
            }
        );

        $this->app->singleton(
            AutomatedContractLoadRegressionCiSuiteAdapter::class,
            static fn (): AutomatedContractLoadRegressionCiSuiteAdapter => $failingAdapter
        );
        $this->app->forgetInstance(AutomatedContractLoadRegressionCiSuiteService::class);

        $startedNs = hrtime(true);
        $response = $this->postJson(self::BASE_URI . '/run', $this->samplePayload(), [
            'X-Tenant-Id' => 'tenant-fallback',
            'X-Tenant-Scopes' => 'r20:f15:execute',
            'Idempotency-Key' => 'idem-fallback-001',
        ]);
        $elapsedMs = (hrtime(true) - $startedNs) / 1_000_000.0;

        $response->assertStatus(201)
            ->assertJsonPath('status', 'degraded')
            ->assertJsonPath('result.degraded', true)
            ->assertJsonPath('result.delivery.mode', 'degraded_local_fallback');

        self::assertLessThan(500.0, $elapsedMs);
    }

    /**
     * @return array<string, mixed>
     */
    private function samplePayload(): array
    {
        return [
            'suite_name' => 'invoise-rj-nightly-ci',
            'git_sha' => '9f8e7d6c',
            'fixtures' => [
                [
                    'name' => 'openapi-contract-check',
                    'kind' => 'contract',
                    'duration_seconds' => 18.4,
                    'passed' => true,
                ],
                [
                    'name' => 'k6-billing-load-profile',
                    'kind' => 'load',
                    'duration_seconds' => 95.2,
                    'passed' => true,
                ],
                [
                    'name' => 'invoice-regression-matrix',
                    'kind' => 'regression',
                    'duration_seconds' => 64.1,
                    'passed' => true,
                ],
            ],
            'baseline_schema' => [
                'endpoints' => [
                    '/invoices' => [
                        'GET' => [
                            'response' => [
                                'type' => 'object',
                                'required' => ['id'],
                                'properties' => [
                                    'id' => ['type' => 'string'],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
            'candidate_schema' => [
                'endpoints' => [
                    '/invoices' => [
                        'GET' => [
                            'response' => [
                                'type' => 'object',
                                'required' => ['id'],
                                'properties' => [
                                    'id' => ['type' => 'string'],
                                    'version' => ['type' => 'string'],
                                ],
                            ],
                        ],
                    ],
                ],
            ],
        ];
    }
}
