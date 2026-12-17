<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Bounded in-process deterministic memoization cache with SHA-256 keying and LRU eviction.
 */
final class DeterministicMemoCache
{
    public const DEFAULT_MAX_ENTRIES = 4096;

    private int $capacity;

    /** @var array<string, array<string, mixed>> */
    private array $entries = [];

    private int $hits = 0;

    private int $misses = 0;

    public function __construct(int $maxEntries = self::DEFAULT_MAX_ENTRIES)
    {
        if ($maxEntries < 1) {
            throw new DomainException(
                'Cache capacity must be at least 1.',
                'INVALID_CACHE_CAPACITY',
                422,
                ['max_entries' => $maxEntries]
            );
        }
        $this->capacity = $maxEntries;
    }

    public static function hashKey(string $rawKey): string
    {
        return hash('sha256', $rawKey);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get(string $key): ?array
    {
        $hashedKey = self::hashKey($key);
        if (!array_key_exists($hashedKey, $this->entries)) {
            $this->misses++;
            return null;
        }

        $value = $this->entries[$hashedKey];
        unset($this->entries[$hashedKey]);
        $this->entries[$hashedKey] = $value;
        $this->hits++;

        return $value;
    }

    /**
     * @param array<string, mixed> $value
     */
    public function put(string $key, array $value): void
    {
        $hashedKey = self::hashKey($key);
        if (array_key_exists($hashedKey, $this->entries)) {
            unset($this->entries[$hashedKey]);
        } elseif (count($this->entries) >= $this->capacity) {
            $evictKey = array_key_first($this->entries);
            if ($evictKey !== null) {
                unset($this->entries[$evictKey]);
            }
        }

        $this->entries[$hashedKey] = $value;
    }

    public function has(string $key): bool
    {
        return array_key_exists(self::hashKey($key), $this->entries);
    }

    /**
     * @return array{hits: int, misses: int, entries: int, capacity: int, hit_rate: float}
     */
    public function stats(): array
    {
        $totalLookups = $this->hits + $this->misses;
        $hitRate = $totalLookups > 0 ? round($this->hits / $totalLookups, 6) : 0.0;

        return [
            'hits' => $this->hits,
            'misses' => $this->misses,
            'entries' => count($this->entries),
            'capacity' => $this->capacity,
            'hit_rate' => $hitRate,
        ];
    }

    public function clear(): void
    {
        $this->entries = [];
        $this->hits = 0;
        $this->misses = 0;
    }
}
