<?php

declare(strict_types=1);

namespace Tests\Benchmarks;

use Core\Client\ChecksumChain;
use Core\Client\DagRuleEvaluator;
use PHPUnit\Framework\TestCase;

final class ClientPaymentPortalSlaBenchmarkTest extends TestCase
{
    public function testSla1P99CachedVerificationLatencyUnder12MsAcross100Checks(): void
    {
        $evaluator = new DagRuleEvaluator(cacheMaxEntries: 256, cacheTtlSeconds: 120.0, cacheEnabled: true);
        $payload = [
            'portal_session_id' => 'psess_sla_cached',
            'invoice_id' => 'inv_sla_cached',
            'client_id' => 'cli_sla_cached',
            'amount' => '250.00',
            'currency' => 'USD',
            'payment_method' => 'card',
            'rules' => [
                'max_amount' => '10000.00',
                'allowed_currencies' => ['USD', 'EUR', 'GBP'],
            ],
        ];

        // Warm cache
        $warm = $evaluator->evaluate('tenant_sla', $payload);
        $this->assertSame('ALLOW', $warm['decision']);
        $this->assertFalse($warm['cache_hit']);

        $latenciesMs = [];
        for ($i = 0; $i < 100; $i++) {
            $start = hrtime(true);
            $res = $evaluator->evaluate('tenant_sla', $payload);
            $latenciesMs[] = (hrtime(true) - $start) / 1_000_000.0;
            $this->assertTrue($res['cache_hit']);
            $this->assertSame('ALLOW', $res['decision']);
        }

        $p99 = $this->percentile($latenciesMs, 99.0);
        $this->assertLessThan(12.0, $p99, sprintf('SLA-1 breach: P99 cached latency %.3fms exceeded 12ms.', $p99));
    }

    public function testSla2P99ColdVerificationLatencyUnder45MsAcross50Checks(): void
    {
        $evaluator = new DagRuleEvaluator(cacheMaxEntries: 256, cacheTtlSeconds: 120.0, cacheEnabled: false);
        $latenciesMs = [];

        for ($i = 1; $i <= 50; $i++) {
            $payload = [
                'portal_session_id' => sprintf('psess_cold_%03d', $i),
                'invoice_id' => sprintf('inv_cold_%03d', $i),
                'client_id' => sprintf('cli_cold_%03d', $i),
                'amount' => number_format(100.0 + $i * 5.25, 2, '.', ''),
                'currency' => 'USD',
                'payment_method' => 'card',
                'rules' => [
                    'max_amount' => '10000.00',
                ],
            ];

            $start = hrtime(true);
            $res = $evaluator->evaluate('tenant_sla_cold', $payload);
            $latenciesMs[] = (hrtime(true) - $start) / 1_000_000.0;
            $this->assertFalse($res['cache_hit']);
            $this->assertSame('ALLOW', $res['decision']);
        }

        $p99 = $this->percentile($latenciesMs, 99.0);
        $this->assertLessThan(45.0, $p99, sprintf('SLA-2 breach: P99 cold latency %.3fms exceeded 45ms.', $p99));
    }

    public function testSla3AuditChainMaintains100PercentTamperEvidentIntegrityAcross30Checkpoints(): void
    {
        $chain = new ChecksumChain();
        $prev = ChecksumChain::GENESIS_CHECKSUM;
        $checkpoints = [];

        for ($i = 1; $i <= 30; $i++) {
            $status = $i === 1 ? 'VERIFIED' : ($i === 30 ? 'SETTLED' : 'PAYMENT_INITIATED');
            $payload = ['seq' => $i, 'invoice_id' => 'inv_chain_30', 'amount' => '199.00'];
            $checksum = $chain->compute($prev, 'tenant_chain', 'idem_chain_30', $status, $payload);
            $checkpoints[] = [
                'previous_checksum' => $prev,
                'status' => $status,
                'payload' => $payload,
                'checksum' => $checksum,
            ];
            $prev = $checksum;
        }

        $this->assertTrue($chain->verifyChain($checkpoints, 'tenant_chain', 'idem_chain_30'));

        // Tamper middle checkpoint -> must fail 100%
        $checkpoints[14]['payload']['amount'] = '199.01';
        $this->assertFalse($chain->verifyChain($checkpoints, 'tenant_chain', 'idem_chain_30'));
    }

    /**
     * @param list<float> $samples
     */
    private function percentile(array $samples, float $p): float
    {
        sort($samples, SORT_NUMERIC);
        $count = count($samples);
        $idx = max(0, min($count - 1, (int) ceil(($p / 100.0) * $count) - 1));

        return $samples[$idx];
    }
}
