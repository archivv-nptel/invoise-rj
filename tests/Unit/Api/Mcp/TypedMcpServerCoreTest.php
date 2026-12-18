<?php

declare(strict_types=1);

namespace Tests\Unit\Api\Mcp;

use Api\Mcp\CapabilityTokenVerifier;
use Api\Mcp\ChecksumChain;
use Api\Mcp\DomainException;
use Api\Mcp\HitlApprovalStateMachine;
use Api\Mcp\ToolSchemaValidator;
use Api\Mcp\TypedMcpServerToolSchemaContractAdapter;
use Api\Mcp\TypedMcpServerToolSchemaContractSchema;
use Api\Mcp\TypedMcpServerToolSchemaContractService;
use PHPUnit\Framework\TestCase;

final class TypedMcpServerCoreTest extends TestCase
{
    public function testToolSchemaValidatorAcceptsValidArgumentsAndClassifiesRisk(): void
    {
        $validator = new ToolSchemaValidator();

        $lowRisk = $validator->validate('invoice.read', [
            'invoice_id' => 'inv_1001',
            'include_line_items' => true,
        ]);

        self::assertSame('LOW', $lowRisk['risk_level']);
        self::assertFalse($lowRisk['mutating']);
        self::assertFalse($lowRisk['requires_hitl']);

        $highRisk = $validator->validate('invoice.void', [
            'invoice_id' => 'inv_1001',
            'reason' => 'Duplicate billing entry',
        ]);

        self::assertSame('HIGH', $highRisk['risk_level']);
        self::assertTrue($highRisk['mutating']);
        self::assertTrue($highRisk['requires_hitl']);
    }

    public function testToolSchemaValidatorRejectsUnknownPropertiesAndTypeMismatches(): void
    {
        $validator = new ToolSchemaValidator();

        try {
            $validator->validate('invoice.read', [
                'invoice_id' => 'inv_1001',
                'extra_injected_field' => 'malicious',
            ]);
            self::fail('Expected unknown property to be rejected.');
        } catch (DomainException $e) {
            self::assertSame(422, $e->httpStatus());
            self::assertSame('SCHEMA_VALIDATION_FAILED', $e->errorCode());
        }

        try {
            $validator->validate('payment.refund', [
                'payment_id' => 'pay_1',
                'amount_cents' => 'not-an-integer',
                'currency' => 'USD',
            ]);
            self::fail('Expected wrong type to be rejected.');
        } catch (DomainException $e) {
            self::assertSame(422, $e->httpStatus());
            self::assertSame('SCHEMA_VALIDATION_FAILED', $e->errorCode());
        }
    }

    public function testCapabilityTokenVerifierEnforcesTenantToolScopeAndExpiry(): void
    {
        $verifier = new CapabilityTokenVerifier('unit-test-r22-secret');
        $now = 1766000000;

        $token = $verifier->issueToken(
            'tenant-alpha',
            ['invoice.read'],
            [CapabilityTokenVerifier::SCOPE_EXECUTE],
            300,
            $now
        );

        $claims = $verifier->verifyToken(
            $token,
            'tenant-alpha',
            'invoice.read',
            [CapabilityTokenVerifier::SCOPE_EXECUTE],
            $now + 10
        );
        self::assertSame('tenant-alpha', $claims['tid']);

        // Cross-tenant binding failure
        try {
            $verifier->verifyToken($token, 'tenant-beta', 'invoice.read', [CapabilityTokenVerifier::SCOPE_EXECUTE], $now + 10);
            self::fail('Expected cross-tenant capability token to fail.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
            self::assertSame('CAPABILITY_TENANT_MISMATCH', $e->errorCode());
        }

        // Unbound tool failure
        try {
            $verifier->verifyToken($token, 'tenant-alpha', 'invoice.void', [CapabilityTokenVerifier::SCOPE_EXECUTE], $now + 10);
            self::fail('Expected unauthorized tool to fail.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
            self::assertSame('CAPABILITY_TOOL_DENIED', $e->errorCode());
        }

        // Expired token failure
        try {
            $verifier->verifyToken($token, 'tenant-alpha', 'invoice.read', [CapabilityTokenVerifier::SCOPE_EXECUTE], $now + 400);
            self::fail('Expected expired token to fail.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
            self::assertSame('CAPABILITY_TOKEN_EXPIRED', $e->errorCode());
        }
    }

    public function testHitlApprovalStateMachineTransitions(): void
    {
        $sm = new HitlApprovalStateMachine();

        self::assertTrue($sm->canTransition(HitlApprovalStateMachine::STATUS_PENDING_APPROVAL, HitlApprovalStateMachine::STATUS_APPROVED));
        self::assertTrue($sm->canTransition(HitlApprovalStateMachine::STATUS_PENDING_APPROVAL, HitlApprovalStateMachine::STATUS_REJECTED));
        self::assertTrue($sm->canTransition(HitlApprovalStateMachine::STATUS_APPROVED, HitlApprovalStateMachine::STATUS_EXECUTED));
        self::assertFalse($sm->canTransition(HitlApprovalStateMachine::STATUS_REJECTED, HitlApprovalStateMachine::STATUS_EXECUTED));
        self::assertTrue($sm->isTerminal(HitlApprovalStateMachine::STATUS_EXECUTED));
        self::assertTrue($sm->isTerminal(HitlApprovalStateMachine::STATUS_REJECTED));
        self::assertTrue($sm->isTerminal(HitlApprovalStateMachine::STATUS_DEGRADED_FALLBACK));

        $this->expectException(DomainException::class);
        $sm->assertTransition(HitlApprovalStateMachine::STATUS_EXECUTED, HitlApprovalStateMachine::STATUS_APPROVED);
    }

    public function testChecksumChainDetectsTampering(): void
    {
        $firstPayload = ['invocation_id' => 'mcp_1', 'status' => 'EXECUTED', 'b' => 2, 'a' => 1];
        $firstChecksum = ChecksumChain::compute($firstPayload, null);

        $secondPayload = ['invocation_id' => 'mcp_2', 'status' => 'PENDING_APPROVAL'];
        $secondChecksum = ChecksumChain::compute($secondPayload, $firstChecksum);

        self::assertSame(64, strlen($firstChecksum));
        self::assertTrue(ChecksumChain::verifyChain([
            ['payload' => ['a' => 1, 'b' => 2, 'status' => 'EXECUTED', 'invocation_id' => 'mcp_1'], 'audit_checksum' => $firstChecksum],
            ['payload' => $secondPayload, 'audit_checksum' => $secondChecksum],
        ]));

        $tampered = $secondPayload;
        $tampered['status'] = 'EXECUTED';
        self::assertFalse(ChecksumChain::verify($tampered, $secondChecksum, $firstChecksum));
    }

    public function testAdapterSsrfCrlfAndCircuitBreakerGuards(): void
    {
        $adapter = new TypedMcpServerToolSchemaContractAdapter(
            standaloneMode: false,
            upstreamUrl: 'https://mcp.meridian.example/v1/invoke',
            allowedHosts: ['mcp.meridian.example'],
            failureThreshold: 2,
            recoverySeconds: 30
        );

        // SSRF blocks localhost / private IP
        try {
            $adapter->assertSafeUrl('https://127.0.0.1/internal');
            self::fail('Expected loopback IP to be blocked.');
        } catch (DomainException $e) {
            self::assertSame(403, $e->httpStatus());
        }

        // CRLF injection blocked
        try {
            $adapter->assertNoCrlf("safe\r\nX-Injected: true", 'header');
            self::fail('Expected CRLF injection to be blocked.');
        } catch (DomainException $e) {
            self::assertSame(400, $e->httpStatus());
            self::assertSame('CRLF_INJECTION_DETECTED', $e->errorCode());
        }

        // Circuit breaker opens after threshold failures and transitions to HALF_OPEN after recovery window
        $t0 = 1766000000;
        self::assertSame(TypedMcpServerToolSchemaContractAdapter::CIRCUIT_CLOSED, $adapter->circuitState($t0));
        $adapter->recordFailure($t0);
        $adapter->recordFailure($t0);
        self::assertSame(TypedMcpServerToolSchemaContractAdapter::CIRCUIT_OPEN, $adapter->circuitState($t0 + 5));
        self::assertSame(TypedMcpServerToolSchemaContractAdapter::CIRCUIT_HALF_OPEN, $adapter->circuitState($t0 + 35));
    }

    public function testPolicyProxyOverheadMeetsSub8MsSla(): void
    {
        $service = new TypedMcpServerToolSchemaContractService(
            new ToolSchemaValidator(),
            new CapabilityTokenVerifier('sla-secret'),
            new HitlApprovalStateMachine(),
            new TypedMcpServerToolSchemaContractSchema(),
            new TypedMcpServerToolSchemaContractAdapter(true),
            null
        );

        $result = $service->invokeTool(
            'tenant-sla',
            [CapabilityTokenVerifier::SCOPE_EXECUTE],
            'idem-sla-001',
            [
                'tool_name' => 'invoice.read',
                'arguments' => ['invoice_id' => 'inv_sla_1'],
            ]
        );

        self::assertSame(201, $result['http_status']);
        self::assertLessThan(8.0, (float) $result['data']['policy_proxy_overhead_ms']);
    }
}
