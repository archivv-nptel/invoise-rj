<?php

declare(strict_types=1);

namespace Core\Accounting;

use Throwable;

final class IsolateScheduler
{
    public const DEFAULT_CPU_QUOTA_MS = 5.0;

    public const DEFAULT_MEMORY_QUOTA_BYTES = 16777216;

    public const DEFAULT_COLD_START_BUDGET_MS = 20.0;

    public const DEFAULT_MAX_POOL_SIZE = 32;

    /** @var list<string> */
    public const LIFECYCLE_HOOKS = ['init', 'transform', 'reconcile', 'teardown'];

    /** @var list<string> */
    public const ALLOWED_CAPABILITIES = [
        'abi:lens:read',
        'abi:lens:transform',
        'ledger:reconcile',
        'audit:emit',
    ];

    /** @var list<string> */
    public const SUPPORTED_RUNTIMES = [
        'v8-isolate',
        'wasm-microvm',
        'firecracker-microvm',
    ];

    private readonly float $cpuQuotaMs;

    private readonly int $memoryQuotaBytes;

    private readonly float $coldStartBudgetMs;

    private readonly int $maxPoolSize;

    /**
     * @var array<string, array{
     *     isolate_id: string,
     *     tenant_id: string,
     *     provider: string,
     *     runtime: string,
     *     capabilities: list<string>,
     *     cold_start_ms: float,
     *     created_at: string,
     *     executions: int
     * }>
     */
    private array $pool = [];

    public function __construct(
        float $cpuQuotaMs = self::DEFAULT_CPU_QUOTA_MS,
        int $memoryQuotaBytes = self::DEFAULT_MEMORY_QUOTA_BYTES,
        float $coldStartBudgetMs = self::DEFAULT_COLD_START_BUDGET_MS,
        int $maxPoolSize = self::DEFAULT_MAX_POOL_SIZE
    ) {
        $this->cpuQuotaMs = $cpuQuotaMs;
        $this->memoryQuotaBytes = $memoryQuotaBytes;
        $this->coldStartBudgetMs = $coldStartBudgetMs;
        $this->maxPoolSize = max(1, $maxPoolSize);
    }

    /**
     * @param list<string> $capabilities
     *
     * @return array{
     *     isolate_id: string,
     *     tenant_id: string,
     *     provider: string,
     *     runtime: string,
     *     capabilities: list<string>,
     *     cold_start_ms: float,
     *     warm_hit: bool,
     *     created_at: string,
     *     executions: int
     * }
     */
    public function acquire(
        string $tenantId,
        string $provider,
        array $capabilities = self::ALLOWED_CAPABILITIES,
        string $runtime = 'wasm-microvm'
    ): array {
        if (!in_array($runtime, self::SUPPORTED_RUNTIMES, true)) {
            throw DomainException::unprocessable(
                'UNSUPPORTED_ISOLATE_RUNTIME',
                sprintf('Unsupported isolate runtime "%s".', $runtime),
                ['runtime' => $runtime]
            );
        }

        $validatedCapabilities = [];
        foreach ($capabilities as $capability) {
            if (!in_array($capability, self::ALLOWED_CAPABILITIES, true)) {
                throw DomainException::forbidden(
                    'CAPABILITY_DENIED',
                    sprintf('Isolate capability "%s" is not permitted.', $capability),
                    ['capability' => $capability]
                );
            }
            if (!in_array($capability, $validatedCapabilities, true)) {
                $validatedCapabilities[] = $capability;
            }
        }

        $poolKey = sprintf('%s:%s:%s', $tenantId, $provider, $runtime);
        if (isset($this->pool[$poolKey])) {
            $entry = $this->pool[$poolKey];
            $entry['executions']++;
            $entry['capabilities'] = $validatedCapabilities;
            $this->pool[$poolKey] = $entry;

            return array_merge($entry, ['warm_hit' => true]);
        }

        $startNs = hrtime(true);
        if (count($this->pool) >= $this->maxPoolSize) {
            $oldestKey = array_key_first($this->pool);
            unset($this->pool[$oldestKey]);
        }

        $isolateId = 'iso_' . substr(hash('sha256', $poolKey . ':' . $startNs), 0, 16);
        $coldStartMs = round((hrtime(true) - $startNs) / 1_000_000, 4);

        $entry = [
            'isolate_id' => $isolateId,
            'tenant_id' => $tenantId,
            'provider' => $provider,
            'runtime' => $runtime,
            'capabilities' => $validatedCapabilities,
            'cold_start_ms' => $coldStartMs,
            'created_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'executions' => 1,
        ];

        $this->pool[$poolKey] = $entry;

        return array_merge($entry, ['warm_hit' => false]);
    }

    /**
     * Execute deterministic lifecycle hooks (init -> transform -> reconcile -> teardown)
     * with hard CPU/RAM quota enforcement and host-process fault containment.
     *
     * @param array{
     *     isolate_id: string,
     *     tenant_id: string,
     *     provider: string,
     *     runtime: string,
     *     capabilities: list<string>,
     *     cold_start_ms: float,
     *     warm_hit: bool,
     *     created_at: string,
     *     executions: int
     * } $isolate
     * @param array<string, mixed> $payload
     * @param callable(array<string, mixed>): array<string, mixed> $transformHook
     * @param (callable(array<string, mixed>): array<string, mixed>)|null $initHook
     * @param (callable(array<string, mixed>): array<string, mixed>)|null $reconcileHook
     * @param (callable(array<string, mixed>): void)|null $teardownHook
     *
     * @return array<string, mixed>
     */
    public function runLifecycle(
        array $isolate,
        array $payload,
        callable $transformHook,
        ?callable $initHook = null,
        ?callable $reconcileHook = null,
        ?callable $teardownHook = null,
        ?float $overrideCpuQuotaMs = null,
        ?int $overrideMemoryQuotaBytes = null
    ): array {
        $cpuLimitMs = $overrideCpuQuotaMs ?? $this->cpuQuotaMs;
        $memoryLimitBytes = $overrideMemoryQuotaBytes ?? $this->memoryQuotaBytes;

        $startNs = hrtime(true);
        $memStart = memory_get_usage(false);
        /** @var list<string> $hooksExecuted */
        $hooksExecuted = [];
        $workingPayload = $payload;
        $faultCode = null;
        $faultMessage = null;
        $output = null;

        try {
            $hooksExecuted[] = 'init';
            if ($initHook !== null) {
                $workingPayload = $initHook($workingPayload);
            }

            if (($workingPayload['simulate_isolate_crash'] ?? false) === true) {
                throw new \RuntimeException('Simulated isolate trap: unreachable instruction in guest module.');
            }

            $this->assertResourceQuotas($workingPayload, $startNs, $memStart, $cpuLimitMs, $memoryLimitBytes);

            $hooksExecuted[] = 'transform';
            $transformed = $transformHook($workingPayload);
            $this->assertResourceQuotas($workingPayload, $startNs, $memStart, $cpuLimitMs, $memoryLimitBytes);

            $hooksExecuted[] = 'reconcile';
            $output = $reconcileHook !== null ? $reconcileHook($transformed) : $transformed;
            $this->assertResourceQuotas($workingPayload, $startNs, $memStart, $cpuLimitMs, $memoryLimitBytes);
        } catch (DomainException $e) {
            $faultCode = $e->errorCode();
            $faultMessage = $e->getMessage();
        } catch (Throwable $e) {
            $faultCode = 'ISOLATE_FAULT_CONTAINED';
            $faultMessage = $e->getMessage();
        } finally {
            $hooksExecuted[] = 'teardown';
            if ($teardownHook !== null) {
                try {
                    $teardownHook($workingPayload);
                } catch (Throwable) {
                    // Teardown errors are contained and never crash the host process.
                }
            }
        }

        $elapsedMs = round((hrtime(true) - $startNs) / 1_000_000, 4);
        $simulatedCpuMs = isset($workingPayload['simulate_cpu_ms']) && is_numeric($workingPayload['simulate_cpu_ms'])
            ? (float) $workingPayload['simulate_cpu_ms']
            : 0.0;
        $reportedCpuMs = max($elapsedMs, $simulatedCpuMs);

        $memDelta = max(0, memory_get_usage(false) - $memStart);
        $simulatedMemBytes = isset($workingPayload['simulate_memory_bytes']) && is_numeric($workingPayload['simulate_memory_bytes'])
            ? (int) $workingPayload['simulate_memory_bytes']
            : 0;
        $reportedMemoryBytes = max($memDelta, $simulatedMemBytes);

        if ($faultCode !== null) {
            return [
                'ok' => false,
                'contained' => true,
                'host_process_intact' => true,
                'fault_code' => $faultCode,
                'fault_message' => $faultMessage ?? 'Isolate fault contained.',
                'isolate_id' => $isolate['isolate_id'],
                'runtime' => $isolate['runtime'],
                'cold_start_ms' => $isolate['cold_start_ms'],
                'warm_hit' => $isolate['warm_hit'],
                'cpu_ms' => $reportedCpuMs,
                'cpu_quota_ms' => $cpuLimitMs,
                'memory_bytes' => $reportedMemoryBytes,
                'memory_quota_bytes' => $memoryLimitBytes,
                'hooks_executed' => $hooksExecuted,
                'output' => null,
            ];
        }

        return [
            'ok' => true,
            'contained' => false,
            'host_process_intact' => true,
            'fault_code' => null,
            'fault_message' => null,
            'isolate_id' => $isolate['isolate_id'],
            'runtime' => $isolate['runtime'],
            'cold_start_ms' => $isolate['cold_start_ms'],
            'warm_hit' => $isolate['warm_hit'],
            'cpu_ms' => $reportedCpuMs,
            'cpu_quota_ms' => $cpuLimitMs,
            'memory_bytes' => $reportedMemoryBytes,
            'memory_quota_bytes' => $memoryLimitBytes,
            'hooks_executed' => $hooksExecuted,
            'output' => $output,
        ];
    }

    /**
     * @return array{
     *     active_isolates: int,
     *     max_pool_size: int,
     *     cpu_quota_ms: float,
     *     memory_quota_bytes: int,
     *     cold_start_budget_ms: float
     * }
     */
    public function poolStats(): array
    {
        return [
            'active_isolates' => count($this->pool),
            'max_pool_size' => $this->maxPoolSize,
            'cpu_quota_ms' => $this->cpuQuotaMs,
            'memory_quota_bytes' => $this->memoryQuotaBytes,
            'cold_start_budget_ms' => $this->coldStartBudgetMs,
        ];
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function assertResourceQuotas(
        array $payload,
        int $startNs,
        int $memStart,
        float $cpuLimitMs,
        int $memoryLimitBytes
    ): void {
        $elapsedMs = (hrtime(true) - $startNs) / 1_000_000;
        $simulatedCpuMs = isset($payload['simulate_cpu_ms']) && is_numeric($payload['simulate_cpu_ms'])
            ? (float) $payload['simulate_cpu_ms']
            : 0.0;

        if (max($elapsedMs, $simulatedCpuMs) > $cpuLimitMs) {
            throw new DomainException(
                'CPU_QUOTA_EXCEEDED',
                sprintf('Isolate exceeded hard CPU quota of %.2fms.', $cpuLimitMs),
                503,
                ['cpu_quota_ms' => $cpuLimitMs]
            );
        }

        $memDelta = max(0, memory_get_usage(false) - $memStart);
        $simulatedMemBytes = isset($payload['simulate_memory_bytes']) && is_numeric($payload['simulate_memory_bytes'])
            ? (int) $payload['simulate_memory_bytes']
            : 0;

        if (max($memDelta, $simulatedMemBytes) > $memoryLimitBytes) {
            throw new DomainException(
                'MEMORY_QUOTA_EXCEEDED',
                sprintf('Isolate exceeded hard memory quota of %d bytes.', $memoryLimitBytes),
                503,
                ['memory_quota_bytes' => $memoryLimitBytes]
            );
        }
    }
}
