<?php

declare(strict_types=1);

namespace App\Production\Batch1\Support;

use App\Security\InvoiseCrypto;

/**
 * Per-tenant resilience guard implementing:
 *  - Isolated per-tenant degraded-mode set (never a global cross-tenant singleton)
 *  - Per-tenant sliding-window circuit breaker (5 failures / 30s default)
 *  - Per-tenant adaptive token-bucket rate limiter (429 RATE_LIMITED)
 *  - CloudEvents 1.0 structured event envelope builder
 *  - Kahn's topological sort DAG cycle detector (rejects cyclic graphs with 400)
 */
final class TenantResilienceGuard
{
    /** @var array<string, bool> */
    private array $degradedTenants = [];

    /** @var array<string, array<int, float>> */
    private array $failureWindows = [];

    /** @var array<string, array{tokens: float, lastRefill: float}> */
    private array $rateBuckets = [];

    public function __construct(
        private readonly int $circuitThreshold = 5,
        private readonly int $circuitWindowSeconds = 30,
        private readonly int $rateLimitPerMinute = 120,
    ) {
    }

    public function setTenantDegraded(string $tenantId, bool $degraded): void
    {
        if ($degraded) {
            $this->degradedTenants[$tenantId] = true;
        } else {
            unset($this->degradedTenants[$tenantId]);
        }
    }

    public function isTenantDegraded(string $tenantId): bool
    {
        if ($this->degradedTenants[$tenantId] ?? false) {
            return true;
        }

        $now = microtime(true);
        $failures = array_values(array_filter(
            $this->failureWindows[$tenantId] ?? [],
            fn (float $ts): bool => ($now - $ts) <= $this->circuitWindowSeconds
        ));
        $this->failureWindows[$tenantId] = $failures;

        return count($failures) >= $this->circuitThreshold;
    }

    public function recordTenantFailure(string $tenantId): void
    {
        $now = microtime(true);
        $failures = array_values(array_filter(
            $this->failureWindows[$tenantId] ?? [],
            fn (float $ts): bool => ($now - $ts) <= $this->circuitWindowSeconds
        ));
        $failures[] = $now;
        $this->failureWindows[$tenantId] = $failures;
    }

    public function consumeRateToken(string $tenantId, float $cost = 1.0): void
    {
        $now = microtime(true);
        $capacity = (float) max(1, $this->rateLimitPerMinute);
        $refillPerSec = $capacity / 60.0;

        $bucket = $this->rateBuckets[$tenantId] ?? [
            'tokens' => $capacity,
            'lastRefill' => $now,
        ];

        $elapsed = max(0.0, $now - $bucket['lastRefill']);
        $tokens = min($capacity, $bucket['tokens'] + ($elapsed * $refillPerSec));

        if ($tokens < $cost) {
            $this->rateBuckets[$tenantId] = ['tokens' => $tokens, 'lastRefill' => $now];
            throw new ProdFeatureException(
                429,
                'RATE_LIMITED',
                'Per-tenant rate limit exceeded. Retry after backoff.',
                retryable: true,
                degradedFallbackUsed: false,
            );
        }

        $this->rateBuckets[$tenantId] = [
            'tokens' => $tokens - $cost,
            'lastRefill' => $now,
        ];
    }

    /**
     * Validates an adjacency-list DAG using Kahn's topological sort algorithm.
     *
     * @param  array<string, array<int, string>>  $adjacency
     * @return array<int, string> Topological order
     */
    public static function validateAcyclicDag(array $adjacency): array
    {
        $inDegree = [];
        foreach ($adjacency as $node => $edges) {
            if (! array_key_exists($node, $inDegree)) {
                $inDegree[$node] = 0;
            }
            foreach ($edges as $target) {
                if (! array_key_exists($target, $inDegree)) {
                    $inDegree[$target] = 0;
                }
                $inDegree[$target]++;
            }
        }

        $queue = [];
        foreach ($inDegree as $node => $deg) {
            if ($deg === 0) {
                $queue[] = $node;
            }
        }

        $order = [];
        while ($queue !== []) {
            $current = array_shift($queue);
            $order[] = $current;
            foreach ($adjacency[$current] ?? [] as $neighbor) {
                $inDegree[$neighbor]--;
                if ($inDegree[$neighbor] === 0) {
                    $queue[] = $neighbor;
                }
            }
        }

        if (count($order) !== count($inDegree)) {
            throw new ProdFeatureException(
                400,
                'CYCLIC_GRAPH_REJECTED',
                'Cyclic dependency graph detected by Kahn topological validation.',
                retryable: false,
            );
        }

        return $order;
    }

    /**
     * Builds a CloudEvents 1.0 structured event envelope with HMAC-SHA256 integrity seal.
     *
     * @param  array<string, mixed>  $data
     * @return array<string, mixed>
     */
    public static function buildCloudEvent(
        string $eventType,
        string $source,
        string $tenantId,
        string $subjectId,
        array $data,
        string $signingSecret,
    ): array {
        $event = [
            'specversion' => '1.0',
            'id' => 'evt_' . bin2hex(random_bytes(12)),
            'type' => $eventType,
            'source' => $source,
            'subject' => $subjectId,
            'time' => gmdate('Y-m-d\TH:i:s\Z'),
            'datacontenttype' => 'application/json',
            'tenantid' => $tenantId,
            'data' => $data,
        ];

        $event['signature_sha256'] = InvoiseCrypto::canonicalPayloadChecksum($event, $signingSecret);

        return $event;
    }

    /**
     * Resolves validated signing secret from environment/config (never hardcoded).
     */
    public static function resolveSigningSecret(): string
    {
        if (function_exists('config')) {
            try {
                $configured = config('invoise_security.signing_secret');
                if (is_string($configured) && strlen($configured) >= 16) {
                    return $configured;
                }
            } catch (\Throwable) {
                // Fall back to validated environment variable when running outside full Laravel kernel
            }
        }

        $envSecret = getenv('INVOISE_SIGNING_SECRET');
        if (is_string($envSecret) && strlen($envSecret) >= 16) {
            return $envSecret;
        }

        if (function_exists('config')) {
            try {
                $appKey = config('app.key');
                if (is_string($appKey) && strlen($appKey) >= 16) {
                    return $appKey;
                }
            } catch (\Throwable) {
                // Ignore when container is unbooted
            }
        }

        throw new ProdFeatureException(
            500,
            'SIGNING_SECRET_UNCONFIGURED',
            'Validated INVOISE_SIGNING_SECRET (>= 16 bytes) must be configured in environment.',
            retryable: false,
        );
    }
}
