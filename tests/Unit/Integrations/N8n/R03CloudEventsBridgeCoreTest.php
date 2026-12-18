<?php

declare(strict_types=1);

namespace Tests\Unit\Integrations\N8n;

use Integrations\N8n\ChecksumChain;
use Integrations\N8n\CloudEventSigner;
use Integrations\N8n\DomainException;
use Integrations\N8n\R03CloudEventsDurableWorkflowBridgeAdapter;
use Integrations\N8n\TenantAuthorizer;
use Integrations\N8n\TransactionalOutboxPoller;
use PHPUnit\Framework\TestCase;

final class R03CloudEventsBridgeCoreTest extends TestCase
{
    public function test_cloudevent_signer_signs_and_verifies_and_detects_tampering(): void
    {
        $signer = new CloudEventSigner('test-hmac-secret-r20-f13', 'k-test-1');

        $envelope = $signer->buildEnvelope(
            eventId: 'ce_0001',
            tenantId: 'tenant-alpha',
            subject: 'invoice/inv_42',
            data: ['invoice_id' => 'inv_42', 'amount_cents' => 12500],
            idempotencyKey: 'idem-0001',
            time: '2026-12-18T10:00:00.000000Z'
        );

        self::assertSame('1.0', $envelope['specversion']);
        self::assertSame(CloudEventSigner::EVENT_TYPE, $envelope['type']);
        self::assertSame(CloudEventSigner::EVENT_SOURCE, $envelope['source']);
        self::assertSame('OWN-05', $envelope['contractid']);
        self::assertSame('contracts.workflow.cloudevents.v1', $envelope['dataschema']);
        self::assertSame('HMAC-SHA256', $envelope['signaturealg']);
        self::assertSame('k-test-1', $envelope['signaturekid']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', (string) $envelope['signature']);
        self::assertTrue($signer->verifyEnvelope($envelope));

        $tampered = $envelope;
        $tampered['data']['amount_cents'] = 99999;
        self::assertFalse($signer->verifyEnvelope($tampered));
    }

    public function test_checksum_chain_is_deterministic_and_links_records(): void
    {
        $first = ChecksumChain::compute(null, 'tenant-alpha', 'ce_1', ['b' => 2, 'a' => 1]);
        $firstReordered = ChecksumChain::compute(null, 'tenant-alpha', 'ce_1', ['a' => 1, 'b' => 2]);

        self::assertSame(64, strlen($first));
        self::assertSame($first, $firstReordered);
        self::assertTrue(ChecksumChain::verify($first, null, 'tenant-alpha', 'ce_1', ['a' => 1, 'b' => 2]));

        $second = ChecksumChain::compute($first, 'tenant-alpha', 'ce_2', ['status' => 'delivered']);
        self::assertNotSame($first, $second);
        self::assertTrue(ChecksumChain::verify($second, $first, 'tenant-alpha', 'ce_2', ['status' => 'delivered']));
        self::assertFalse(ChecksumChain::verify($second, null, 'tenant-alpha', 'ce_2', ['status' => 'delivered']));
    }

    public function test_outbox_poller_enqueue_sla_dedup_exponential_retry_and_dlq(): void
    {
        $signer = new CloudEventSigner('test-hmac-secret-r20-f13');
        $poller = new TransactionalOutboxPoller($signer, maxAttempts: 2, baseBackoffMs: 250, maxBackoffMs: 5000);

        self::assertSame(250, $poller->computeNextBackoffMs(1));
        self::assertSame(500, $poller->computeNextBackoffMs(2));
        self::assertSame(1000, $poller->computeNextBackoffMs(3));

        $prepared = $poller->prepareOutboxRecord(
            recordId: 'ce_retry_1',
            tenantId: 'tenant-alpha',
            idempotencyKey: 'idem-retry-1',
            workflowKey: 'invoice.paid.sync',
            subject: 'invoice/inv_100',
            data: ['invoice_id' => 'inv_100']
        );

        self::assertSame(TransactionalOutboxPoller::STATUS_PENDING, $prepared['status']);
        self::assertLessThan(TransactionalOutboxPoller::ENQUEUE_SLA_MS, $prepared['enqueue_latency_ms']);
        self::assertTrue($prepared['sla_met']);

        $nowMs = 1_700_000_000_000;

        // Pass duplicate record in same batch to verify deduplication + first failure -> retrying
        $batch1 = $poller->processBatch(
            [$prepared, $prepared],
            static fn (): array => ['delivered' => false, 'error' => 'upstream 503'],
            $nowMs
        );

        self::assertSame(1, $batch1['processed']);
        self::assertSame(1, $batch1['retried']);
        self::assertSame(1, $batch1['deduplicated']);
        self::assertSame(0, $batch1['dlq']);
        self::assertSame(TransactionalOutboxPoller::STATUS_RETRYING, $batch1['updated_records'][0]['status']);
        self::assertSame($nowMs + 250, $batch1['updated_records'][0]['payload']['delivery']['next_attempt_at_ms']);

        // Second attempt after backoff elapses -> transitions to DLQ (maxAttempts = 2)
        $batch2 = $poller->processBatch(
            [$batch1['updated_records'][0]],
            static fn (): array => ['delivered' => false, 'error' => 'upstream still down'],
            $nowMs + 300
        );

        self::assertSame(1, $batch2['processed']);
        self::assertSame(1, $batch2['dlq']);
        self::assertSame(TransactionalOutboxPoller::STATUS_DLQ, $batch2['updated_records'][0]['status']);
        self::assertSame('upstream still down', $batch2['updated_records'][0]['payload']['delivery']['dlq_reason']);
    }

    public function test_adapter_blocks_ssrf_crlf_invalid_mtls_and_trips_circuit_breaker(): void
    {
        $adapter = new R03CloudEventsDurableWorkflowBridgeAdapter([
            'standalone_mode' => true,
            'circuit_failure_threshold' => 2,
            'circuit_cooldown_seconds' => 60,
        ]);

        // Valid HTTPS host passes
        $adapter->assertSafeTargetUrl('https://workflows.meridian.example/n8n/hook');

        // SSRF private IP blocked
        try {
            $adapter->assertSafeTargetUrl('https://169.254.169.254/latest/meta-data');
            self::fail('Expected SSRF exception for link-local metadata IP.');
        } catch (DomainException $exception) {
            self::assertSame(403, $exception->getHttpStatus());
            self::assertSame('SSRF_PRIVATE_IP_BLOCKED', $exception->getErrorCode());
        }

        // Non-HTTPS blocked
        try {
            $adapter->assertSafeTargetUrl('http://workflows.meridian.example/hook');
            self::fail('Expected non-HTTPS URL to be rejected.');
        } catch (DomainException $exception) {
            self::assertSame(403, $exception->getHttpStatus());
            self::assertSame('SSRF_NON_HTTPS_BLOCKED', $exception->getErrorCode());
        }

        // CRLF header injection blocked
        try {
            $adapter->sanitizeHeaders(['X-Test' => "ok\r\nX-Injected: evil"]);
            self::fail('Expected CRLF injection exception.');
        } catch (DomainException $exception) {
            self::assertSame(403, $exception->getHttpStatus());
            self::assertSame('CRLF_INJECTION_BLOCKED', $exception->getErrorCode());
        }

        // Circuit breaker opens after 2 consecutive failures
        $now = time();
        $adapter->recordFailure($now);
        self::assertFalse($adapter->isCircuitOpen($now));
        $adapter->recordFailure($now + 1);
        self::assertTrue($adapter->isCircuitOpen($now + 5));
        self::assertSame(R03CloudEventsDurableWorkflowBridgeAdapter::CIRCUIT_OPEN, $adapter->getCircuitState());

        // Half-open after cooldown
        self::assertFalse($adapter->isCircuitOpen($now + 65));
        self::assertSame(R03CloudEventsDurableWorkflowBridgeAdapter::CIRCUIT_HALF_OPEN, $adapter->getCircuitState());
    }

    public function test_tenant_authorizer_enforces_tenant_scopes_and_idor(): void
    {
        self::assertSame('tenant-alpha', TenantAuthorizer::validateTenantId('tenant-alpha'));
        self::assertSame(['r20:f13:read', 'r20:f13:execute'], TenantAuthorizer::parseScopes('r20:f13:read, r20:f13:execute'));

        TenantAuthorizer::assertScope(['r20:f13:read'], TenantAuthorizer::SCOPE_READ);
        TenantAuthorizer::assertTenantOwnership('tenant-alpha', 'tenant-alpha');

        $this->expectException(DomainException::class);
        TenantAuthorizer::assertTenantOwnership('tenant-beta', 'tenant-alpha');
    }
}
