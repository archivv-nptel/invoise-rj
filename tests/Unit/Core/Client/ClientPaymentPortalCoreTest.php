<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Client;

use Core\Client\ChecksumChain;
use Core\Client\CircuitBreaker;
use Core\Client\ClientSelfServicePaymentPortalsSchema;
use Core\Client\ClientSelfServicePaymentPortalsService;
use Core\Client\CryptographicDigestVerifier;
use Core\Client\DagRuleEvaluator;
use Core\Client\DomainException;
use Core\Client\FeatureFlags;
use Core\Client\TelemetryRingBuffer;
use Core\Client\TenantAuthorizer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClientPaymentPortalCoreTest extends TestCase
{
    private const SCHEMA_VERSION = 'internal.core.v1';

    public function testDagRuleEvaluatorAllowsValidTopologicalGraphAndCachesRepeatEvaluation(): void
    {
        $evaluator = new DagRuleEvaluator(cacheMaxEntries: 128, cacheTtlSeconds: 60.0, cacheEnabled: true);
        $payload = [
            'portal_session_id' => 'psess_dag_001',
            'invoice_id' => 'inv_dag_001',
            'client_id' => 'cli_dag_001',
            'amount' => '250.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'rules' => [
                'max_amount' => '5000.00',
                'allowed_currencies' => ['USD', 'EUR'],
                'allowed_payment_methods' => ['card', 'ach'],
            ],
        ];

        $first = $evaluator->evaluate('tenant_alpha', $payload);
        $this->assertSame('ALLOW', $first['decision']);
        $this->assertFalse($first['cache_hit']);
        $this->assertEmpty($first['failed_rules']);
        $this->assertNotEmpty($first['evaluated_nodes']);

        $second = $evaluator->evaluate('tenant_alpha', $payload);
        $this->assertSame('ALLOW', $second['decision']);
        $this->assertTrue($second['cache_hit']);
        $this->assertSame($first['policy_digest'], $second['policy_digest']);
    }

    public function testDagRuleEvaluatorDeniesFailClosedWhenRulePredicateFails(): void
    {
        $evaluator = new DagRuleEvaluator();
        $payload = [
            'portal_session_id' => 'psess_dag_002',
            'invoice_id' => 'inv_dag_002',
            'client_id' => 'cli_dag_002',
            'amount' => '99999.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'rules' => [
                'max_amount' => '500.00',
            ],
        ];

        $result = $evaluator->evaluate('tenant_alpha', $payload);
        $this->assertSame('DENY', $result['decision']);
        $this->assertNotEmpty($result['failed_rules']);
    }

    public function testDagRuleEvaluatorDetectsCycleAndFailsClosed(): void
    {
        $evaluator = new DagRuleEvaluator();
        $this->expectException(DomainException::class);
        $evaluator->topologicalSort(
            ['rule_a', 'rule_b'],
            ['rule_a' => ['rule_b'], 'rule_b' => ['rule_a']]
        );
    }

    public function testCryptographicDigestVerifierSha256AndEd25519SignVerifyAndTamperRejection(): void
    {
        $verifier = new CryptographicDigestVerifier();
        $payload = [
            'portal_session_id' => 'psess_crypto_01',
            'invoice_id' => 'inv_crypto_01',
            'amount' => '199.00',
            'currency' => 'USD',
        ];

        $digest = $verifier->computeDigest($payload);
        $this->assertSame(64, strlen($digest));
        $this->assertTrue($verifier->verifyDigest($payload, $digest));
        $this->assertFalse($verifier->verifyDigest(array_merge($payload, ['amount' => '200.00']), $digest));

        $keys = $verifier->generateKeyPair();
        $signature = $verifier->signPayload($payload, $keys['secret_key']);
        $this->assertTrue($verifier->verifySignature($payload, $signature, $keys['public_key']));
        $this->assertFalse($verifier->verifySignature(array_merge($payload, ['amount' => '999.00']), $signature, $keys['public_key']));

        $integrity = $verifier->verifyPayloadIntegrity($payload, $digest, $signature, $keys['public_key'], true);
        $this->assertTrue($integrity['digest_verified']);
        $this->assertTrue($integrity['signature_verified']);
    }

    public function testChecksumChainMaintainsTamperEvidentIntegrity(): void
    {
        $chain = new ChecksumChain();
        $p1 = ['step' => 1, 'invoice_id' => 'inv_1'];
        $p2 = ['step' => 2, 'invoice_id' => 'inv_1', 'status' => 'SETTLED'];

        $c1 = $chain->compute(ChecksumChain::GENESIS_CHECKSUM, 'tenant_a', 'idem_1', 'VERIFIED', $p1);
        $c2 = $chain->compute($c1, 'tenant_a', 'idem_1', 'SETTLED', $p2);

        $checkpoints = [
            ['previous_checksum' => ChecksumChain::GENESIS_CHECKSUM, 'status' => 'VERIFIED', 'payload' => $p1, 'checksum' => $c1],
            ['previous_checksum' => $c1, 'status' => 'SETTLED', 'payload' => $p2, 'checksum' => $c2],
        ];

        $this->assertTrue($chain->verifyChain($checkpoints, 'tenant_a', 'idem_1'));

        $checkpoints[1]['payload']['status'] = 'TAMPERED';
        $this->assertFalse($chain->verifyChain($checkpoints, 'tenant_a', 'idem_1'));
    }

    public function testCircuitBreakerStateTransitionsWithInjectableClock(): void
    {
        $now = 1000.0;
        $cb = new CircuitBreaker(
            failureThreshold: 3,
            openTimeoutSeconds: 30.0,
            healthProbeIntervalSeconds: 15.0,
            clock: static function () use (&$now): float {
                return $now;
            }
        );

        $this->assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());
        $this->assertTrue($cb->canAttempt());

        $cb->recordFailure();
        $cb->recordFailure();
        $cb->recordFailure();
        $this->assertSame(CircuitBreaker::STATE_OPEN, $cb->getState());
        $this->assertFalse($cb->canAttempt());

        $now += 31.0;
        $this->assertSame(CircuitBreaker::STATE_HALF_OPEN, $cb->getState());
        $this->assertTrue($cb->canAttempt());

        $cb->recordSuccess();
        $this->assertSame(CircuitBreaker::STATE_CLOSED, $cb->getState());
        $this->assertSame(0, $cb->getFailureCount());
    }

    public function testTelemetryRingBufferBoundedCapacityAndDroppedCount(): void
    {
        $buf = new TelemetryRingBuffer(capacity: 3);
        for ($i = 1; $i <= 5; $i++) {
            $buf->recordSpan("portal.span.{$i}", "corr-{$i}", 'tenant_a', 1.5 * $i, 'OK', ['i' => $i]);
        }

        $this->assertSame(3, $buf->capacity());
        $this->assertSame(3, $buf->count());
        $this->assertSame(2, $buf->droppedCount());
        $this->assertCount(3, $buf->snapshot());
    }

    #[DataProvider('authorizerCasesProvider')]
    public function testTenantAuthorizerEnforcesRolesIsolationAndZedToken(
        string $action,
        ?string $actorTenant,
        string $role,
        ?string $resourceTenant,
        ?string $zedToken,
        bool $shouldAllow
    ): void {
        $auth = new TenantAuthorizer();
        if ($shouldAllow) {
            $res = $auth->authorize($action, $actorTenant, $role, $resourceTenant, $zedToken);
            $this->assertTrue($res['authorized']);
        } else {
            $this->expectException(DomainException::class);
            $auth->authorize($action, $actorTenant, $role, $resourceTenant, $zedToken);
        }
    }

    /**
     * @return array<string, array{string, ?string, string, ?string, ?string, bool}>
     */
    public static function authorizerCasesProvider(): array
    {
        return [
            'operator execute same tenant' => ['execute', 'tenant_alpha', 'portal_operator', 'tenant_alpha', 'zt_valid_001', true],
            'viewer read same tenant' => ['read', 'tenant_alpha', 'viewer', 'tenant_alpha', 'zt_valid_001', true],
            'viewer execute denied' => ['execute', 'tenant_alpha', 'viewer', 'tenant_alpha', 'zt_valid_001', false],
            'cross-tenant operator denied' => ['read', 'tenant_beta', 'portal_operator', 'tenant_alpha', 'zt_valid_001', false],
            'missing tenant denied' => ['execute', null, 'portal_operator', null, 'zt_valid_001', false],
            'malformed zed token denied' => ['read', 'tenant_alpha', 'viewer', 'tenant_alpha', 'bad!! token', false],
        ];
    }

    public function testSchemaServiceAndFeatureFlagsLifecycle(): void
    {
        $flags = new FeatureFlags(['r20_f05_enabled' => true]);
        $this->assertTrue($flags->isFeatureEnabled());

        $schema = new ClientSelfServicePaymentPortalsSchema();
        $bad = $schema->validateExecutePayload(['schema_version' => 'bad.v99']);
        $this->assertFalse($bad['valid']);

        $service = new ClientSelfServicePaymentPortalsService(featureFlags: $flags);
        $payload = [
            'schema_version' => self::SCHEMA_VERSION,
            'portal_session_id' => 'psess_svc_01',
            'invoice_id' => 'inv_svc_01',
            'client_id' => 'cli_svc_01',
            'amount' => '150.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'metadata' => null,
        ];

        $res = $service->executeVerification('tenant_svc', 'idem_svc_1', $payload, 'corr_svc_1');
        $this->assertSame('VERIFIED', $res['status']);
        $this->assertFalse($res['degraded_fallback_used']);

        $trans = $service->computeTransition(
            'tenant_svc',
            'idem_svc_1',
            $res['status'],
            $res['audit_checksum'],
            $res,
            ['schema_version' => self::SCHEMA_VERSION, 'target_status' => 'PAYMENT_INITIATED', 'expected_version' => 1, 'reason' => 'Client clicked pay'],
            'corr_svc_2'
        );
        $this->assertSame('PAYMENT_INITIATED', $trans['status']);

        $frames = $service->buildSseFrames('exec_1', 'tenant_svc', 'corr_svc_2', $res, 'PAYMENT_INITIATED', $trans['audit_checksum'], false);
        $this->assertCount(3, $frames);
    }
}
