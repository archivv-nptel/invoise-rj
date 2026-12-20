<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use Tests\TestCase;

final class R26CrmSyncSecurityTest extends TestCase
{
    private const BASE_URI = '/api/v2/invoise_rj/r26-crm-deal-to-invoice-auto-sync';
    private const SCHEMA_VERSION = 'internal.core.v1';
    private const WEBHOOK_SECRET = 'r26-security-test-webhook-secret';

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('database.default', 'sqlite');
        config()->set('database.connections.sqlite.database', ':memory:');
        config()->set('r26_crm_sync.webhook_secret', self::WEBHOOK_SECRET);
        config()->set('r26_crm_sync.mode', 'standalone_l1');

        DB::purge('sqlite');
        DB::reconnect('sqlite');

        $migration = require base_path('database/migrations/2026_12_16_000003_create_invoise_rj_core_f04_state_f04_table.php');
        if (is_object($migration) && method_exists($migration, 'up')) {
            $migration->up();
        }
    }

    public function testCrossTenantIdorBlocked403OnShowTransitionAndStreamWithZeroLeak(): void
    {
        $victimTenant = 'tenant-victim-99';
        $victimAccount = 'Confidential Victim Aerospace Corp';
        $victimEmail = 'secret-billing@victim-aero.example.com';
        $victimDealId = 'DL-VICTIM-SECRET-77';

        $createResponse = $this->postJson(
            self::BASE_URI,
            [
                'schema_version' => self::SCHEMA_VERSION,
                'deal_id' => $victimDealId,
                'crm_provider' => 'salesforce',
                'deal_name' => 'Classified Aerospace Deal',
                'deal_stage' => 'closed_won',
                'customer_name' => $victimAccount,
                'customer_email' => $victimEmail,
                'currency' => 'USD',
                'tax_rate_pct' => '5.00',
                'payment_terms_days' => 30,
                'source_text' => sprintf(
                    'Deal %s for %s (%s). 1 Classified Package @ 999.00 USD.',
                    $victimDealId,
                    $victimAccount,
                    $victimEmail
                ),
                'line_items' => [
                    [
                        'description' => 'Classified Package',
                        'quantity' => '1',
                        'unit_price' => '999.00',
                    ],
                ],
                'metadata' => null,
            ],
            $this->headers($victimTenant, 'crm_sync_operator', 'idem-victim-create')
        );
        $createResponse->assertStatus(201);
        $executionId = (string) $createResponse->json('execution_id');

        $attackerHeaders = $this->headers('tenant-attacker-01', 'admin', 'idem-attacker-op');

        // Cross-tenant SHOW -> 403 + zero victim leak
        $showResponse = $this->getJson(self::BASE_URI . '/' . $executionId, $attackerHeaders);
        $showResponse->assertStatus(403);
        $this->assertNoVictimLeak((string) $showResponse->getContent(), $victimTenant, $victimAccount, $victimEmail, $victimDealId);

        // Cross-tenant TRANSITION -> 403 + zero victim leak
        $transitionResponse = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'APPROVED',
                'expected_version' => 1,
                'reason' => 'Unauthorized cross-tenant transition',
            ],
            $attackerHeaders
        );
        $transitionResponse->assertStatus(403);
        $this->assertNoVictimLeak((string) $transitionResponse->getContent(), $victimTenant, $victimAccount, $victimEmail, $victimDealId);

        // Cross-tenant STREAM -> 403 + zero victim leak
        $streamResponse = $this->get(self::BASE_URI . '/' . $executionId . '/stream', $attackerHeaders);
        $streamResponse->assertStatus(403);
        $this->assertNoVictimLeak((string) $streamResponse->getContent(), $victimTenant, $victimAccount, $victimEmail, $victimDealId);
    }

    public function testMissingTenantHeaderReturns401(): void
    {
        $response = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-NO-TENANT'),
            [
                'X-Actor-Role' => 'crm_sync_operator',
                'Idempotency-Key' => 'idem-no-tenant',
                'X-Zed-Token' => 'zed_v1_validtoken001',
                'Accept' => 'application/json',
            ]
        );

        $response->assertStatus(401);
    }

    public function testMissingIdempotencyKeyReturns422(): void
    {
        $response = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-NO-IDEM'),
            [
                'X-Tenant-Id' => 'tenant-alpha',
                'X-Actor-Role' => 'crm_sync_operator',
                'X-Zed-Token' => 'zed_v1_validtoken001',
                'Accept' => 'application/json',
            ]
        );

        $response->assertStatus(422);
    }

    public function testViewerRoleBlocked403OnExecuteAndTransition(): void
    {
        // Viewer cannot execute
        $executeResponse = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-VIEWER-EXEC'),
            $this->headers('tenant-alpha', 'viewer', 'idem-viewer-exec')
        );
        $executeResponse->assertStatus(403);

        // Create as crm_sync_operator, then attempt transition as viewer -> 403
        $created = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-VIEWER-TRANS'),
            $this->headers('tenant-alpha', 'crm_sync_operator', 'idem-op-create')
        );
        $created->assertStatus(201);
        $executionId = (string) $created->json('execution_id');

        $transitionResponse = $this->postJson(
            self::BASE_URI . '/' . $executionId . '/transition',
            [
                'schema_version' => self::SCHEMA_VERSION,
                'target_status' => 'APPROVED',
                'expected_version' => 1,
                'reason' => 'Viewer attempting approval',
            ],
            $this->headers('tenant-alpha', 'viewer', 'idem-viewer-trans')
        );
        $transitionResponse->assertStatus(403);
    }

    public function testMalformedZedTokenReturns422(): void
    {
        $headers = $this->headers('tenant-alpha', 'crm_sync_operator', 'idem-bad-zed');
        $headers['X-Zed-Token'] = 'malformed!!token with spaces';

        $response = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-BAD-ZED'),
            $headers
        );

        $response->assertStatus(422);
    }

    public function testOversizedAndCrlfInjectedHeadersReturn422(): void
    {
        // Oversized Idempotency-Key (>255 bytes)
        $oversizedHeaders = $this->headers('tenant-alpha', 'crm_sync_operator', str_repeat('k', 300));
        $oversizedResponse = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-OVERSIZED'),
            $oversizedHeaders
        );
        $oversizedResponse->assertStatus(422);

        // CRLF injection in Idempotency-Key
        $crlfHeaders = $this->headers('tenant-alpha', 'crm_sync_operator', "idem-crlf\r\nX-Injected: evil");
        $crlfResponse = $this->postJson(
            self::BASE_URI,
            $this->samplePayload('DL-SEC-CRLF'),
            $crlfHeaders
        );
        $crlfResponse->assertStatus(422);
    }

    public function testForgedWebhookSignatureReturns401(): void
    {
        $payload = $this->samplePayload('DL-SEC-FORGED-HOOK');
        $rawBody = json_encode($payload, JSON_THROW_ON_ERROR);
        $forgedSignature = 'sha256=' . hash_hmac('sha256', $rawBody, 'wrong-attacker-secret');

        $response = $this->call(
            'POST',
            self::BASE_URI . '/webhook',
            [],
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_X_TENANT_ID' => 'tenant-alpha',
                'HTTP_IDEMPOTENCY_KEY' => 'idem-forged-hook',
                'HTTP_X_R26_SIGNATURE' => $forgedSignature,
            ],
            $rawBody
        );

        $response->assertStatus(401);
    }

    private function assertNoVictimLeak(
        string $responseBody,
        string $victimTenant,
        string $victimAccount,
        string $victimEmail,
        string $victimDealId
    ): void {
        $this->assertStringNotContainsString($victimTenant, $responseBody);
        $this->assertStringNotContainsString($victimAccount, $responseBody);
        $this->assertStringNotContainsString($victimEmail, $responseBody);
        $this->assertStringNotContainsString($victimDealId, $responseBody);
    }

    /**
     * @return array<string, string>
     */
    private function headers(string $tenantId, string $role, ?string $idempotencyKey = null): array
    {
        $headers = [
            'X-Tenant-Id' => $tenantId,
            'X-Actor-Role' => $role,
            'X-Zed-Token' => 'zed_v1_validtoken001',
            'Accept' => 'application/json',
        ];

        if ($idempotencyKey !== null) {
            $headers['Idempotency-Key'] = $idempotencyKey;
        }

        return $headers;
    }

    /**
     * @return array<string, mixed>
     */
    private function samplePayload(string $dealId): array
    {
        return [
            'schema_version' => self::SCHEMA_VERSION,
            'deal_id' => $dealId,
            'crm_provider' => 'salesforce',
            'deal_name' => 'Security Test Deal',
            'deal_stage' => 'closed_won',
            'customer_name' => 'SecureCorp Inc.',
            'customer_email' => 'ap@securecorp.example.com',
            'currency' => 'USD',
            'tax_rate_pct' => '5.00',
            'payment_terms_days' => 30,
            'source_text' => sprintf(
                'Deal %s for SecureCorp Inc. 1 License @ 100.00 USD.',
                $dealId
            ),
            'line_items' => [
                [
                    'description' => 'License',
                    'quantity' => '1',
                    'unit_price' => '100.00',
                ],
            ],
            'metadata' => null,
        ];
    }
}
