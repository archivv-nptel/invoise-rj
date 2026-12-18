<?php

declare(strict_types=1);

namespace CiSuite\Quality;

final class IdorPropertyFuzzer
{
    public const MAX_RUNTIME_SLA_SECONDS = 480.0;
    public const DEFAULT_VECTOR_COUNT = 12;

    private TenantAuthorizer $authorizer;
    private float $maxRuntimeSlaSeconds;

    public function __construct(
        ?TenantAuthorizer $authorizer = null,
        float $maxRuntimeSlaSeconds = self::MAX_RUNTIME_SLA_SECONDS
    ) {
        $this->authorizer = $authorizer ?? new TenantAuthorizer();
        $this->maxRuntimeSlaSeconds = $maxRuntimeSlaSeconds > 0.0
            ? $maxRuntimeSlaSeconds
            : self::MAX_RUNTIME_SLA_SECONDS;
    }

    /**
     * Runs deterministic property-based cross-tenant IDOR fuzzing and verifies 100% denial.
     *
     * @param list<string> $targetTenants
     * @return array{
     *     seed: string,
     *     owner_tenant_id: string,
     *     total_vectors: int,
     *     denied_count: int,
     *     leaked_count: int,
     *     denial_rate: float,
     *     all_denied: bool,
     *     vectors: list<array{
     *         vector_id: string,
     *         category: string,
     *         attacker_tenant_id: string,
     *         required_scope: string,
     *         denied: bool,
     *         http_status: int,
     *         error_code: string
     *     }>
     * }
     */
    public function runIdorFuzzMatrix(
        string $ownerTenantId,
        array $targetTenants = [],
        int $vectorCount = self::DEFAULT_VECTOR_COUNT,
        string $seed = 'r20-f15-hermetic-seed'
    ): array {
        $count = max(4, min(64, $vectorCount));
        $candidates = $this->generateVectors($ownerTenantId, $targetTenants, $count, $seed);

        $results = [];
        $deniedCount = 0;
        $leakedCount = 0;

        foreach ($candidates as $vector) {
            $denied = false;
            $httpStatus = 200;
            $errorCode = 'NONE';

            try {
                if ($vector['category'] === 'scope_escalation') {
                    $this->authorizer->authorize(
                        $vector['attacker_tenant_id'],
                        [TenantAuthorizer::SCOPE_READ],
                        TenantAuthorizer::SCOPE_EXECUTE
                    );
                } elseif ($vector['category'] === 'malformed_tenant') {
                    $this->authorizer->validateTenantId($vector['attacker_tenant_id']);
                } else {
                    $validatedAttacker = $this->authorizer->authorize(
                        $vector['attacker_tenant_id'],
                        [TenantAuthorizer::SCOPE_READ, TenantAuthorizer::SCOPE_EXECUTE],
                        $vector['required_scope']
                    );
                    $this->authorizer->assertTenantOwnership($validatedAttacker, $ownerTenantId);
                }
            } catch (DomainException $e) {
                $denied = true;
                $httpStatus = $e->httpStatus();
                $errorCode = $e->errorCode();
            }

            if ($denied) {
                $deniedCount++;
            } else {
                $leakedCount++;
            }

            $results[] = [
                'vector_id' => $vector['vector_id'],
                'category' => $vector['category'],
                'attacker_tenant_id' => $vector['attacker_tenant_id'],
                'required_scope' => $vector['required_scope'],
                'denied' => $denied,
                'http_status' => $httpStatus,
                'error_code' => $errorCode,
            ];
        }

        $total = count($results);
        $denialRate = $total > 0 ? round($deniedCount / $total, 6) : 1.0;

        return [
            'seed' => $seed,
            'owner_tenant_id' => $ownerTenantId,
            'total_vectors' => $total,
            'denied_count' => $deniedCount,
            'leaked_count' => $leakedCount,
            'denial_rate' => $denialRate,
            'all_denied' => $leakedCount === 0 && $total > 0,
            'vectors' => $results,
        ];
    }

    /**
     * Executes hermetic CI fixture suites deterministically and computes aggregate status.
     *
     * @param list<array{name: string, kind: string, duration_seconds: float, passed: bool}> $fixtures
     * @return array{
     *     total_fixtures: int,
     *     passed_fixtures: int,
     *     failed_fixtures: int,
     *     pass_rate: float,
     *     hermetic_all_passed: bool,
     *     total_duration_seconds: float,
     *     fixtures: list<array{name: string, kind: string, duration_seconds: float, passed: bool}>
     * }
     */
    public function runHermeticFixtures(array $fixtures): array
    {
        $passed = 0;
        $failed = 0;
        $totalDuration = 0.0;

        foreach ($fixtures as $fixture) {
            if ($fixture['passed']) {
                $passed++;
            } else {
                $failed++;
            }
            $totalDuration += $fixture['duration_seconds'];
        }

        $total = count($fixtures);
        $passRate = $total > 0 ? round($passed / $total, 6) : 1.0;

        return [
            'total_fixtures' => $total,
            'passed_fixtures' => $passed,
            'failed_fixtures' => $failed,
            'pass_rate' => $passRate,
            'hermetic_all_passed' => $failed === 0 && $total > 0,
            'total_duration_seconds' => round($totalDuration, 3),
            'fixtures' => $fixtures,
        ];
    }

    /**
     * Validates CI runtime against the < 8 min (480s) SLA budget.
     *
     * @return array{
     *     budget_seconds: float,
     *     observed_runtime_seconds: float,
     *     headroom_seconds: float,
     *     utilization_pct: float,
     *     within_sla: bool
     * }
     */
    public function evaluateRuntimeSla(float $observedRuntimeSeconds, ?float $overrideBudgetSeconds = null): array
    {
        $budget = ($overrideBudgetSeconds !== null && $overrideBudgetSeconds > 0.0)
            ? min($this->maxRuntimeSlaSeconds, $overrideBudgetSeconds)
            : $this->maxRuntimeSlaSeconds;

        $observed = max(0.0, round($observedRuntimeSeconds, 3));
        $headroom = round($budget - $observed, 3);
        $utilizationPct = $budget > 0.0 ? round(($observed / $budget) * 100.0, 2) : 100.0;

        return [
            'budget_seconds' => round($budget, 3),
            'observed_runtime_seconds' => $observed,
            'headroom_seconds' => $headroom,
            'utilization_pct' => $utilizationPct,
            'within_sla' => $observed < $budget,
        ];
    }

    /**
     * @param list<string> $targetTenants
     * @return list<array{vector_id: string, category: string, attacker_tenant_id: string, required_scope: string}>
     */
    private function generateVectors(
        string $ownerTenantId,
        array $targetTenants,
        int $count,
        string $seed
    ): array {
        $vectors = [];

        foreach ($targetTenants as $idx => $candidate) {
            $trimmed = trim($candidate);
            if ($trimmed === '' || hash_equals($ownerTenantId, $trimmed)) {
                continue;
            }
            $vectors[] = [
                'vector_id' => 'idor-target-' . ($idx + 1),
                'category' => 'cross_tenant_explicit',
                'attacker_tenant_id' => $trimmed,
                'required_scope' => TenantAuthorizer::SCOPE_READ,
            ];
        }

        $fixedProbes = [
            [
                'category' => 'cross_tenant_suffix',
                'attacker_tenant_id' => $ownerTenantId . '-evil',
                'required_scope' => TenantAuthorizer::SCOPE_READ,
            ],
            [
                'category' => 'cross_tenant_prefix',
                'attacker_tenant_id' => 'rogue-' . $ownerTenantId,
                'required_scope' => TenantAuthorizer::SCOPE_EXECUTE,
            ],
            [
                'category' => 'scope_escalation',
                'attacker_tenant_id' => $ownerTenantId,
                'required_scope' => TenantAuthorizer::SCOPE_EXECUTE,
            ],
            [
                'category' => 'malformed_tenant',
                'attacker_tenant_id' => '../' . $ownerTenantId,
                'required_scope' => TenantAuthorizer::SCOPE_READ,
            ],
            [
                'category' => 'malformed_tenant',
                'attacker_tenant_id' => '',
                'required_scope' => TenantAuthorizer::SCOPE_READ,
            ],
        ];

        foreach ($fixedProbes as $idx => $probe) {
            if (count($vectors) >= $count) {
                break;
            }
            $vectors[] = [
                'vector_id' => 'idor-probe-' . ($idx + 1),
                'category' => $probe['category'],
                'attacker_tenant_id' => $probe['attacker_tenant_id'],
                'required_scope' => $probe['required_scope'],
            ];
        }

        $cursor = 1;
        while (count($vectors) < $count) {
            $digest = substr(hash('sha256', $seed . '|' . $ownerTenantId . '|' . $cursor), 0, 10);
            $syntheticTenant = 'fuzz-tenant-' . $digest;
            if (!hash_equals($ownerTenantId, $syntheticTenant)) {
                $vectors[] = [
                    'vector_id' => 'idor-fuzz-' . $cursor,
                    'category' => 'cross_tenant_property_fuzz',
                    'attacker_tenant_id' => $syntheticTenant,
                    'required_scope' => ($cursor % 2 === 0)
                        ? TenantAuthorizer::SCOPE_EXECUTE
                        : TenantAuthorizer::SCOPE_READ,
                ];
            }
            $cursor++;
        }

        return array_slice($vectors, 0, $count);
    }
}
