<?php

declare(strict_types=1);

namespace Tests\Unit\Auth\Rebac;

use Auth\Rebac\AdaptiveTokenBucket;
use Auth\Rebac\ChecksumChain;
use Auth\Rebac\DomainException;
use Auth\Rebac\R22AuthzedRebacTenantIsolationAdapter;
use Auth\Rebac\R22AuthzedRebacTenantIsolationSchema;
use Auth\Rebac\RebacTupleEvaluator;
use Auth\Rebac\SlidingWindowCircuitBreaker;
use Auth\Rebac\TransactionalOutbox;
use PHPUnit\Framework\TestCase;

final class R22AuthzedRebacCoreTest extends TestCase
{
    public function testAdaptiveTokenBucketEnforcesLimitsAndAdapts(): void
    {
        $now = 1000.0;
        $bucket = new AdaptiveTokenBucket(
            capacity: 20,
            refillRatePerSecond: 5.0,
            minCapacity: 5,
            maxCapacity: 50,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        self::assertTrue($bucket->consume('tenant-a', 15.0));
        self::assertTrue($bucket->consume('tenant-a', 5.0));
        self::assertFalse($bucket->consume('tenant-a', 1.0));

        // Advance clock by 2 seconds => +10 tokens refilled.
        $now += 2.0;
        self::assertTrue($bucket->consume('tenant-a', 10.0));
        self::assertFalse($bucket->consume('tenant-a', 1.0));

        // High error rate shrinks effective capacity.
        $before = $bucket->effectiveCapacity('tenant-a');
        $bucket->adapt('tenant-a', 0.25, 350.0);
        self::assertLessThan($before, $bucket->effectiveCapacity('tenant-a'));
    }

    public function testSlidingWindowCircuitBreakerOpensAtFiveFailuresInThirtySeconds(): void
    {
        $now = 2000.0;
        $breaker = new SlidingWindowCircuitBreaker(
            failureThreshold: 5,
            windowSeconds: 30,
            recoveryTimeoutSeconds: 30,
            halfOpenSuccessThreshold: 1,
            clock: static function () use (&$now): float {
                return $now;
            },
        );

        self::assertSame(SlidingWindowCircuitBreaker::STATE_CLOSED, $breaker->state());
        self::assertTrue($breaker->allowRequest());

        for ($i = 0; $i < 4; $i++) {
            $breaker->recordFailure();
            $now += 2.0;
        }

        self::assertSame(SlidingWindowCircuitBreaker::STATE_CLOSED, $breaker->state());
        self::assertSame(4, $breaker->failureCountInWindow());

        // 5th failure within 30s window opens the circuit.
        $breaker->recordFailure();
        self::assertSame(SlidingWindowCircuitBreaker::STATE_OPEN, $breaker->state());
        self::assertFalse($breaker->allowRequest());

        // After 30s recovery timeout, circuit transitions to HALF_OPEN.
        $now += 30.5;
        self::assertSame(SlidingWindowCircuitBreaker::STATE_HALF_OPEN, $breaker->state());
        self::assertTrue($breaker->allowRequest());

        // Success in HALF_OPEN closes the circuit.
        $breaker->recordSuccess();
        self::assertSame(SlidingWindowCircuitBreaker::STATE_CLOSED, $breaker->state());
        self::assertSame(0, $breaker->failureCountInWindow());
    }

    public function testRebacTupleEvaluationAndCrossTenantIsolation(): void
    {
        $evaluator = new RebacTupleEvaluator();
        $evaluator->grantTuple('tenant-alpha', 'user:alice', 'owner', 'invoice:inv-1');

        $allowed = $evaluator->check('tenant-alpha', 'user:alice', 'viewer', 'invoice:inv-1');
        self::assertTrue($allowed['allowed']);
        self::assertSame('ALLOW', $allowed['decision']);
        self::assertSame('explicit_tuple', $allowed['evaluation_mode']);

        $denied = $evaluator->check('tenant-alpha', 'user:bob', 'editor', 'invoice:inv-1');
        self::assertFalse($denied['allowed']);
        self::assertSame('DENY', $denied['decision']);

        // [SES-1] Cross-tenant object access must throw 403 TENANT_ISOLATION_VIOLATION.
        try {
            $evaluator->check('tenant-alpha', 'tenant:tenant-alpha/user:alice', 'viewer', 'tenant:tenant-beta/invoice:inv-1');
            self::fail('Expected cross-tenant isolation DomainException.');
        } catch (DomainException $exception) {
            self::assertSame(403, $exception->httpStatus());
            self::assertSame('TENANT_ISOLATION_VIOLATION', $exception->errorCode());
        }
    }

    public function testTransactionalOutboxIdempotentEnqueueAndReplay(): void
    {
        $outbox = new TransactionalOutbox();
        $checksum = ChecksumChain::compute(['incident' => 'inc-1']);
        $event = R22AuthzedRebacTenantIsolationSchema::buildCloudEvent(
            'inc-1',
            'tenant-alpha',
            R22AuthzedRebacTenantIsolationSchema::STATE_EVALUATED,
            ['incident_id' => 'inc-1'],
            $checksum,
        );

        $first = $outbox->enqueue('tenant-alpha', 'idem-1', $event);
        $second = $outbox->enqueue('tenant-alpha', 'idem-1', $event);

        self::assertFalse($first['duplicate']);
        self::assertTrue($second['duplicate']);
        self::assertSame(1, $outbox->pendingCount('tenant-alpha'));

        $replay = $outbox->replay('tenant-alpha', static fn (array $dispatched): bool => isset($dispatched['id']));
        self::assertSame(1, $replay['replayed_count']);
        self::assertSame(0, $replay['failed_count']);
        self::assertSame(0, $outbox->pendingCount('tenant-alpha'));
    }

    public function testChecksumChainDetectsTampering(): void
    {
        $p1 = ['id' => 'inc-1', 'tenant_id' => 'tenant-a', 'status' => 'EVALUATED'];
        $h1 = ChecksumChain::compute($p1);

        $p2 = ['id' => 'inc-2', 'tenant_id' => 'tenant-a', 'status' => 'DEGRADED_FALLBACK'];
        $h2 = ChecksumChain::compute($p2, $h1);

        self::assertSame(64, strlen($h1));
        self::assertSame(64, strlen($h2));
        self::assertTrue(ChecksumChain::verifyChain([
            ['payload' => $p1, 'checksum' => $h1],
            ['payload' => $p2, 'checksum' => $h2],
        ]));

        // Tampered payload must fail chain verification.
        $tampered = $p2;
        $tampered['status'] = 'DENIED';
        self::assertFalse(ChecksumChain::verifyChain([
            ['payload' => $p1, 'checksum' => $h1],
            ['payload' => $tampered, 'checksum' => $h2],
        ]));
    }

    public function testAdapterBlocksSsrfAndCrlfInjection(): void
    {
        $breaker = new SlidingWindowCircuitBreaker();
        $adapter = new R22AuthzedRebacTenantIsolationAdapter($breaker, ['standalone_mode' => true]);

        // SSRF checks: private IP, metadata host, non-HTTPS scheme.
        foreach ([
            'https://127.0.0.1/v1/check',
            'https://169.254.169.254/latest/meta-data',
            'https://localhost/v1/check',
            'http://authzed.example.com/v1/check',
        ] as $unsafeUrl) {
            try {
                $adapter->validateEndpointUrl($unsafeUrl);
                self::fail('Expected SSRF validation error for ' . $unsafeUrl);
            } catch (DomainException $exception) {
                self::assertSame('SECURITY_VIOLATION', $exception->errorCode());
            }
        }

        self::assertSame(
            'https://authzed.example.com/v1/check',
            $adapter->validateEndpointUrl('https://authzed.example.com/v1/check'),
        );

        // CRLF injection check.
        try {
            $adapter->assertSafeHeaderValue('X-Tenant-Id', "tenant-a\r\nX-Injected: evil");
            self::fail('Expected CRLF security violation.');
        } catch (DomainException $exception) {
            self::assertSame('SECURITY_VIOLATION', $exception->errorCode());
        }
    }
}
