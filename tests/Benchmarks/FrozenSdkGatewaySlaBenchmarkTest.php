<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\TestCase;
use Sdk\V1\ApiKeyGrantManager;
use Sdk\V1\FrozenContractCompatibilityChecker;

final class FrozenSdkGatewaySlaBenchmarkTest extends TestCase
{
    public function testGatewayAuthAndGrantVerificationP99Under15ms(): void
    {
        $manager = new ApiKeyGrantManager('inv_v1', 'bench-pepper-r20-f16', 3600);
        $now = new DateTimeImmutable('2026-12-18T10:00:00Z', new DateTimeZone('UTC'));

        $grant = $manager->issueGrant(
            grantId: 'grant_bench_001',
            tenantId: 'tenant-bench',
            clientName: 'Benchmark SDK Client',
            scopes: ['sdk:v1:invoices:read', 'sdk:v1:grpc:invoke'],
            ttlSeconds: 3600,
            now: $now
        );

        self::assertLessThan(ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS, $grant['auth_validation_ms']);

        $latenciesMs = [];
        for ($i = 0; $i < 100; $i++) {
            $start = hrtime(true);
            $result = $manager->verifyGrant(
                $grant['plain_api_key'],
                $grant,
                'sdk:v1:invoices:read',
                $now
            );
            $elapsedMs = (hrtime(true) - $start) / 1_000_000.0;

            self::assertTrue($result['valid']);
            self::assertLessThan(ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS, $result['auth_validation_ms']);
            $latenciesMs[] = $elapsedMs;
        }

        sort($latenciesMs);
        $p99Index = (int) floor(0.99 * (count($latenciesMs) - 1));
        $p99Ms = $latenciesMs[$p99Index];

        self::assertLessThan(15.0, $p99Ms, 'Gateway auth P99 latency must stay below 15ms.');
    }

    public function testFrozenContractCompatibilityVerificationUnder500ms(): void
    {
        $checker = new FrozenContractCompatibilityChecker();
        $baseline = $checker->frozenV1Baseline();

        $start = hrtime(true);
        for ($i = 0; $i < 50; $i++) {
            $report = $checker->verifyCompatibility($baseline);
            self::assertTrue($report['compatible']);
            self::assertSame([], $report['breaking_changes']);
        }
        $elapsedMs = (hrtime(true) - $start) / 1_000_000.0;

        self::assertLessThan(500.0, $elapsedMs, 'Frozen contract compatibility batch must complete well under 500ms.');
    }
}
