<?php

declare(strict_types=1);

namespace Core\Client;

use InvalidArgumentException;

final class DagRuleEvaluator
{
    /** @var list<string> */
    private const DEFAULT_NODES = [
        'invoice_ownership',
        'currency_allowlist',
        'amount_limits',
        'payment_method_policy',
        'velocity_risk_cap',
        'ed25519_digest_gate',
    ];

    /** @var array<string, list<string>> */
    private const DEFAULT_EDGES = [
        'invoice_ownership' => ['currency_allowlist', 'amount_limits'],
        'currency_allowlist' => ['amount_limits'],
        'amount_limits' => ['payment_method_policy', 'velocity_risk_cap'],
        'payment_method_policy' => ['ed25519_digest_gate'],
        'velocity_risk_cap' => ['ed25519_digest_gate'],
        'ed25519_digest_gate' => [],
    ];

    /** @var list<string> */
    private const DEFAULT_ALLOWED_CURRENCIES = [
        'USD',
        'EUR',
        'GBP',
        'CAD',
        'AUD',
        'INR',
    ];

    /** @var list<string> */
    private const DEFAULT_ALLOWED_PAYMENT_METHODS = [
        'card',
        'ach',
        'sepa',
        'bank_transfer',
        'wire',
        'wallet',
    ];

    private const DEFAULT_MIN_AMOUNT = '0.01';
    private const DEFAULT_MAX_AMOUNT = '100000.00';
    private const DEFAULT_MAX_RISK_SCORE = 80;
    private const DEFAULT_MAX_ATTEMPTS = 10;

    private int $cacheMaxEntries;
    private float $cacheTtlSeconds;
    private bool $cacheEnabled;
    /** @var callable(): float */
    private $clock;

    /**
     * @var array<string, array{
     *     expires_at: float,
     *     decision: 'ALLOW'|'DENY',
     *     evaluated_nodes: list<string>,
     *     failed_rules: list<string>,
     *     policy_digest: string
     * }>
     */
    private array $cache = [];

    /**
     * @param (callable(): float)|null $clock
     */
    public function __construct(
        int $cacheMaxEntries = 512,
        float $cacheTtlSeconds = 60.0,
        bool $cacheEnabled = true,
        ?callable $clock = null
    ) {
        if ($cacheMaxEntries < 1) {
            throw new InvalidArgumentException('Cache max entries must be at least 1.');
        }
        if ($cacheTtlSeconds <= 0.0) {
            throw new InvalidArgumentException('Cache TTL seconds must be positive.');
        }

        $this->cacheMaxEntries = $cacheMaxEntries;
        $this->cacheTtlSeconds = $cacheTtlSeconds;
        $this->cacheEnabled = $cacheEnabled;
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $verificationContext
     * @return array{
     *     decision: 'ALLOW'|'DENY',
     *     cache_hit: bool,
     *     evaluated_nodes: list<string>,
     *     failed_rules: list<string>,
     *     policy_digest: string,
     *     latency_ms: float
     * }
     */
    public function evaluate(
        string $tenantId,
        array $payload,
        array $verificationContext = []
    ): array {
        $startedAt = hrtime(true);
        $now = $this->now();

        $rules = is_array($payload['rules'] ?? null) ? $payload['rules'] : [];
        $nodes = $this->resolveNodes($rules);
        $edges = $this->resolveEdges($rules, $nodes);

        // Always detect cycles deterministically (fail-closed before cache lookup)
        $orderedNodes = $this->topologicalSort($nodes, $edges);

        $cacheKey = $this->buildCacheKey($tenantId, $payload, $verificationContext, $orderedNodes);
        if ($this->cacheEnabled && array_key_exists($cacheKey, $this->cache)) {
            $cached = $this->cache[$cacheKey];
            if ($cached['expires_at'] > $now) {
                unset($this->cache[$cacheKey]);
                $this->cache[$cacheKey] = $cached;

                return [
                    'decision' => $cached['decision'],
                    'cache_hit' => true,
                    'evaluated_nodes' => $cached['evaluated_nodes'],
                    'failed_rules' => $cached['failed_rules'],
                    'policy_digest' => $cached['policy_digest'],
                    'latency_ms' => $this->elapsedMs($startedAt),
                ];
            }

            unset($this->cache[$cacheKey]);
        }

        $failedRules = [];
        foreach ($orderedNodes as $node) {
            if (!$this->evaluateNode($node, $payload, $rules, $verificationContext)) {
                $failedRules[] = $node;
            }
        }

        $decision = $failedRules === [] ? 'ALLOW' : 'DENY';
        $policyDigest = hash(
            'sha256',
            json_encode(
                [
                    'tenant_id' => $tenantId,
                    'ordered_nodes' => $orderedNodes,
                    'failed_rules' => $failedRules,
                    'decision' => $decision,
                ],
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
            )
        );

        if ($this->cacheEnabled) {
            $this->evictExpired($now);
            while (count($this->cache) >= $this->cacheMaxEntries) {
                $oldestKey = array_key_first($this->cache);
                if ($oldestKey === null) {
                    break;
                }
                unset($this->cache[$oldestKey]);
            }

            $this->cache[$cacheKey] = [
                'expires_at' => $now + $this->cacheTtlSeconds,
                'decision' => $decision,
                'evaluated_nodes' => $orderedNodes,
                'failed_rules' => $failedRules,
                'policy_digest' => $policyDigest,
            ];
        }

        return [
            'decision' => $decision,
            'cache_hit' => false,
            'evaluated_nodes' => $orderedNodes,
            'failed_rules' => $failedRules,
            'policy_digest' => $policyDigest,
            'latency_ms' => $this->elapsedMs($startedAt),
        ];
    }

    /**
     * @param list<string> $nodes
     * @param array<string, list<string>> $edges
     * @return list<string>
     */
    public function topologicalSort(array $nodes, array $edges): array
    {
        $inDegree = [];
        $adjacency = [];

        foreach ($nodes as $node) {
            $inDegree[$node] = 0;
            $adjacency[$node] = [];
        }

        foreach ($edges as $from => $targets) {
            if (!array_key_exists($from, $inDegree)) {
                throw new DomainException(
                    'INVALID_POLICY_DAG',
                    sprintf('DAG edge references unknown source node "%s".', $from),
                    422
                );
            }

            foreach ($targets as $to) {
                if (!array_key_exists($to, $inDegree)) {
                    throw new DomainException(
                        'INVALID_POLICY_DAG',
                        sprintf('DAG edge references unknown target node "%s".', $to),
                        422
                    );
                }

                $adjacency[$from][] = $to;
                $inDegree[$to]++;
            }
        }

        $queue = [];
        foreach ($nodes as $node) {
            if ($inDegree[$node] === 0) {
                $queue[] = $node;
            }
        }

        $sorted = [];
        while ($queue !== []) {
            $current = array_shift($queue);
            $sorted[] = $current;

            foreach ($adjacency[$current] as $neighbor) {
                $inDegree[$neighbor]--;
                if ($inDegree[$neighbor] === 0) {
                    $queue[] = $neighbor;
                }
            }
        }

        if (count($sorted) !== count($nodes)) {
            throw new DomainException(
                'POLICY_DAG_CYCLE_DETECTED',
                'Policy evaluation DAG contains a cycle and cannot be evaluated.',
                422
            );
        }

        return $sorted;
    }

    public function clearCache(): void
    {
        $this->cache = [];
    }

    public function getCacheSize(): int
    {
        return count($this->cache);
    }

    /**
     * @param array<string, mixed> $rules
     * @return list<string>
     */
    private function resolveNodes(array $rules): array
    {
        if (!isset($rules['dag_nodes']) || !is_array($rules['dag_nodes'])) {
            return self::DEFAULT_NODES;
        }

        $resolved = [];
        foreach ($rules['dag_nodes'] as $node) {
            if (!is_string($node) || trim($node) === '') {
                throw new DomainException(
                    'INVALID_POLICY_DAG',
                    'DAG node names must be non-empty strings.',
                    422
                );
            }
            $trimmed = trim($node);
            if (!in_array($trimmed, $resolved, true)) {
                $resolved[] = $trimmed;
            }
        }

        if ($resolved === []) {
            throw new DomainException(
                'INVALID_POLICY_DAG',
                'Policy DAG must contain at least one rule node.',
                422
            );
        }

        return $resolved;
    }

    /**
     * @param array<string, mixed> $rules
     * @param list<string> $nodes
     * @return array<string, list<string>>
     */
    private function resolveEdges(array $rules, array $nodes): array
    {
        if (!isset($rules['dag_edges'])) {
            if ($nodes === self::DEFAULT_NODES) {
                return self::DEFAULT_EDGES;
            }

            $emptyEdges = [];
            foreach ($nodes as $node) {
                $emptyEdges[$node] = [];
            }

            return $emptyEdges;
        }

        if (!is_array($rules['dag_edges'])) {
            throw new DomainException(
                'INVALID_POLICY_DAG',
                'DAG edges must be an associative map of node dependencies.',
                422
            );
        }

        $resolved = [];
        foreach ($rules['dag_edges'] as $from => $targets) {
            if (!is_string($from) || !is_array($targets)) {
                throw new DomainException(
                    'INVALID_POLICY_DAG',
                    'DAG edge definitions must map node names to lists of target node names.',
                    422
                );
            }
            $targetList = [];
            foreach ($targets as $target) {
                if (!is_string($target) || trim($target) === '') {
                    throw new DomainException(
                        'INVALID_POLICY_DAG',
                        'DAG edge targets must be non-empty strings.',
                        422
                    );
                }
                $targetList[] = trim($target);
            }
            $resolved[trim($from)] = $targetList;
        }

        return $resolved;
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $rules
     * @param array<string, mixed> $verificationContext
     */
    private function evaluateNode(
        string $node,
        array $payload,
        array $rules,
        array $verificationContext
    ): bool {
        return match ($node) {
            'invoice_ownership' => $this->checkInvoiceOwnership($payload, $rules),
            'currency_allowlist' => $this->checkCurrencyAllowlist($payload, $rules),
            'amount_limits' => $this->checkAmountLimits($payload, $rules),
            'payment_method_policy' => $this->checkPaymentMethodPolicy($payload, $rules),
            'velocity_risk_cap' => $this->checkVelocityRiskCap($payload, $rules),
            'ed25519_digest_gate' => $this->checkEd25519DigestGate($rules, $verificationContext),
            default => false,
        };
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $rules
     */
    private function checkInvoiceOwnership(array $payload, array $rules): bool
    {
        $invoiceId = $payload['invoice_id'] ?? null;
        $clientId = $payload['client_id'] ?? null;
        if (!is_string($invoiceId) || trim($invoiceId) === '' || !is_string($clientId) || trim($clientId) === '') {
            return false;
        }

        $expectedOwner = $rules['expected_client_id'] ?? ($rules['invoice_owner_id'] ?? null);
        if ($expectedOwner !== null) {
            if (!is_string($expectedOwner) || !hash_equals($expectedOwner, $clientId)) {
                return false;
            }
        }

        $metadata = is_array($payload['metadata'] ?? null) ? $payload['metadata'] : [];
        if (array_key_exists('invoice_owner_id', $metadata)) {
            $metaOwner = $metadata['invoice_owner_id'];
            if (!is_string($metaOwner) || !hash_equals($metaOwner, $clientId)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $rules
     */
    private function checkCurrencyAllowlist(array $payload, array $rules): bool
    {
        $currency = $payload['currency'] ?? null;
        if (!is_string($currency) || trim($currency) === '') {
            return false;
        }

        $allowedCurrencies = self::DEFAULT_ALLOWED_CURRENCIES;
        if (array_key_exists('allowed_currencies', $rules)) {
            if (!is_array($rules['allowed_currencies']) || $rules['allowed_currencies'] === []) {
                return false;
            }
            $allowedCurrencies = [];
            foreach ($rules['allowed_currencies'] as $item) {
                if (is_string($item) && trim($item) !== '') {
                    $allowedCurrencies[] = strtoupper(trim($item));
                }
            }
        }

        return in_array(strtoupper(trim($currency)), $allowedCurrencies, true);
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $rules
     */
    private function checkAmountLimits(array $payload, array $rules): bool
    {
        $amount = $this->normalizeDecimal($payload['amount'] ?? null);
        if ($amount === null) {
            return false;
        }

        $minAmount = array_key_exists('min_amount', $rules)
            ? $this->normalizeDecimal($rules['min_amount'])
            : self::DEFAULT_MIN_AMOUNT;
        $maxAmount = array_key_exists('max_amount', $rules)
            ? $this->normalizeDecimal($rules['max_amount'])
            : self::DEFAULT_MAX_AMOUNT;

        if ($minAmount === null || $maxAmount === null) {
            return false;
        }

        if (bccomp($amount, '0', 4) <= 0) {
            return false;
        }

        if (bccomp($amount, $minAmount, 4) < 0) {
            return false;
        }

        if (bccomp($amount, $maxAmount, 4) > 0) {
            return false;
        }

        return true;
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $rules
     */
    private function checkPaymentMethodPolicy(array $payload, array $rules): bool
    {
        $method = $payload['payment_method'] ?? null;
        if (!is_string($method) || trim($method) === '') {
            return false;
        }

        $allowedMethods = self::DEFAULT_ALLOWED_PAYMENT_METHODS;
        if (array_key_exists('allowed_payment_methods', $rules)) {
            if (!is_array($rules['allowed_payment_methods']) || $rules['allowed_payment_methods'] === []) {
                return false;
            }
            $allowedMethods = [];
            foreach ($rules['allowed_payment_methods'] as $item) {
                if (is_string($item) && trim($item) !== '') {
                    $allowedMethods[] = strtolower(trim($item));
                }
            }
        }

        return in_array(strtolower(trim($method)), $allowedMethods, true);
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $rules
     */
    private function checkVelocityRiskCap(array $payload, array $rules): bool
    {
        $amount = $this->normalizeDecimal($payload['amount'] ?? null);
        if ($amount === null) {
            return false;
        }

        if (array_key_exists('daily_limit_amount', $rules)) {
            $dailyLimit = $this->normalizeDecimal($rules['daily_limit_amount']);
            $dailyTotal = array_key_exists('daily_total_amount', $rules)
                ? $this->normalizeDecimal($rules['daily_total_amount'])
                : '0.00';

            if ($dailyLimit === null || $dailyTotal === null) {
                return false;
            }

            $projectedTotal = bcadd($dailyTotal, $amount, 4);
            if (bccomp($projectedTotal, $dailyLimit, 4) > 0) {
                return false;
            }
        }

        if (array_key_exists('recent_attempt_count', $rules)) {
            $attempts = $rules['recent_attempt_count'];
            $maxAttempts = $rules['max_attempts'] ?? self::DEFAULT_MAX_ATTEMPTS;
            if (!is_int($attempts) || !is_int($maxAttempts) || $attempts < 0 || $attempts > $maxAttempts) {
                return false;
            }
        }

        if (array_key_exists('risk_score', $rules)) {
            $riskScore = $rules['risk_score'];
            $maxRiskScore = $rules['max_risk_score'] ?? self::DEFAULT_MAX_RISK_SCORE;
            if (
                (!is_int($riskScore) && !is_float($riskScore))
                || (!is_int($maxRiskScore) && !is_float($maxRiskScore))
                || $riskScore < 0
                || $riskScore > $maxRiskScore
            ) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string, mixed> $rules
     * @param array<string, mixed> $verificationContext
     */
    private function checkEd25519DigestGate(array $rules, array $verificationContext): bool
    {
        $digestVerified = $verificationContext['digest_verified'] ?? true;
        if ($digestVerified !== true) {
            return false;
        }

        $requireEd25519 = (bool) ($verificationContext['ed25519_required'] ?? false)
            || (bool) ($rules['require_ed25519'] ?? false);

        if ($requireEd25519) {
            return ($verificationContext['signature_verified'] ?? false) === true;
        }

        return true;
    }

    /**
     * @return numeric-string|null
     */
    private function normalizeDecimal(mixed $value): ?string
    {
        if (is_int($value)) {
            return (string) $value;
        }

        if (is_float($value)) {
            if (!is_finite($value)) {
                return null;
            }
            $formatted = sprintf('%.4F', $value);

            return $formatted;
        }

        if (is_string($value)) {
            $trimmed = trim($value);
            if (preg_match('/^\d+(\.\d{1,4})?$/', $trimmed) === 1 && is_numeric($trimmed)) {
                return $trimmed;
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $verificationContext
     * @param list<string> $orderedNodes
     */
    private function buildCacheKey(
        string $tenantId,
        array $payload,
        array $verificationContext,
        array $orderedNodes
    ): string {
        $material = $this->sortRecursive([
            'tenant_id' => $tenantId,
            'payload' => $payload,
            'verification' => $verificationContext,
            'nodes' => $orderedNodes,
        ]);

        return hash(
            'sha256',
            json_encode($material, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)
        );
    }

    /**
     * @param array<int|string, mixed> $data
     * @return array<int|string, mixed>
     */
    private function sortRecursive(array $data): array
    {
        if (!array_is_list($data)) {
            ksort($data, SORT_STRING);
        }

        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = $this->sortRecursive($value);
            }
        }

        return $data;
    }

    private function evictExpired(float $now): void
    {
        foreach ($this->cache as $key => $entry) {
            if ($entry['expires_at'] <= $now) {
                unset($this->cache[$key]);
            }
        }
    }

    private function now(): float
    {
        return (float) ($this->clock)();
    }

    private function elapsedMs(int $startedAtNs): float
    {
        return round((hrtime(true) - $startedAtNs) / 1_000_000, 3);
    }
}
