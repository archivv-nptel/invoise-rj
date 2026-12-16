<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

final class RoaringBitmapFilter
{
    private const DENSE_THRESHOLD = 4096;

    /** @var array<int, array<int, true>> */
    private array $sparseBuckets = [];

    /** @var array<int, array<int, int>> */
    private array $bitsetBuckets = [];

    /**
     * @param list<int> $ids
     */
    public static function fromIds(array $ids): self
    {
        $bitmap = new self();
        foreach ($ids as $id) {
            $bitmap->add($id);
        }

        return $bitmap;
    }

    public function add(int $id): void
    {
        if ($id < 0) {
            throw DomainException::validation('Roaring bitmap IDs must be non-negative integers.', [
                'id' => $id,
            ]);
        }

        $high = $id >> 16;
        $low = $id & 0xFFFF;

        if (isset($this->bitsetBuckets[$high])) {
            $word = $low >> 6;
            $mask = 1 << ($low & 63);
            $this->bitsetBuckets[$high][$word] = ($this->bitsetBuckets[$high][$word] ?? 0) | $mask;

            return;
        }

        $this->sparseBuckets[$high][$low] = true;

        if (count($this->sparseBuckets[$high]) > self::DENSE_THRESHOLD) {
            $this->promoteBucketToBitset($high);
        }
    }

    public function contains(int $id): bool
    {
        if ($id < 0) {
            return false;
        }

        $high = $id >> 16;
        $low = $id & 0xFFFF;

        if (isset($this->bitsetBuckets[$high])) {
            $word = $low >> 6;
            $mask = 1 << ($low & 63);

            return (($this->bitsetBuckets[$high][$word] ?? 0) & $mask) !== 0;
        }

        return isset($this->sparseBuckets[$high][$low]);
    }

    public function cardinality(): int
    {
        $total = 0;

        foreach ($this->sparseBuckets as $bucket) {
            $total += count($bucket);
        }

        foreach ($this->bitsetBuckets as $words) {
            foreach ($words as $bits) {
                $total += self::popcount64($bits);
            }
        }

        return $total;
    }

    public function intersect(self $other): self
    {
        $result = new self();
        $highKeys = array_intersect($this->highKeys(), $other->highKeys());

        foreach ($highKeys as $high) {
            $thisDense = isset($this->bitsetBuckets[$high]);
            $otherDense = isset($other->bitsetBuckets[$high]);

            if (!$thisDense && !$otherDense) {
                $common = array_intersect_key($this->sparseBuckets[$high], $other->sparseBuckets[$high]);
                if ($common !== []) {
                    $result->sparseBuckets[$high] = $common;
                }
            } elseif ($thisDense && $otherDense) {
                $commonWords = [];
                foreach ($this->bitsetBuckets[$high] as $wordIdx => $bits) {
                    if (isset($other->bitsetBuckets[$high][$wordIdx])) {
                        $masked = $bits & $other->bitsetBuckets[$high][$wordIdx];
                        if ($masked !== 0) {
                            $commonWords[$wordIdx] = $masked;
                        }
                    }
                }
                if ($commonWords !== []) {
                    $result->bitsetBuckets[$high] = $commonWords;
                }
            } else {
                $sparse = $thisDense ? $other->sparseBuckets[$high] : $this->sparseBuckets[$high];
                $bitset = $thisDense ? $this->bitsetBuckets[$high] : $other->bitsetBuckets[$high];
                $common = [];
                foreach ($sparse as $low => $_) {
                    $word = $low >> 6;
                    $mask = 1 << ($low & 63);
                    if ((($bitset[$word] ?? 0) & $mask) !== 0) {
                        $common[$low] = true;
                    }
                }
                if ($common !== []) {
                    $result->sparseBuckets[$high] = $common;
                }
            }
        }

        return $result;
    }

    public function union(self $other): self
    {
        $result = new self();
        $result->sparseBuckets = $this->sparseBuckets;
        $result->bitsetBuckets = $this->bitsetBuckets;

        foreach ($other->sparseBuckets as $high => $bucket) {
            if (isset($result->bitsetBuckets[$high])) {
                foreach ($bucket as $low => $_) {
                    $word = $low >> 6;
                    $mask = 1 << ($low & 63);
                    $result->bitsetBuckets[$high][$word] = ($result->bitsetBuckets[$high][$word] ?? 0) | $mask;
                }
            } else {
                $existing = $result->sparseBuckets[$high] ?? [];
                $result->sparseBuckets[$high] = $existing + $bucket;
                if (count($result->sparseBuckets[$high]) > self::DENSE_THRESHOLD) {
                    $result->promoteBucketToBitset($high);
                }
            }
        }

        foreach ($other->bitsetBuckets as $high => $words) {
            if (isset($result->sparseBuckets[$high])) {
                $result->promoteBucketToBitset($high);
            }
            if (!isset($result->bitsetBuckets[$high])) {
                $result->bitsetBuckets[$high] = $words;
            } else {
                foreach ($words as $wordIdx => $bits) {
                    $result->bitsetBuckets[$high][$wordIdx] = ($result->bitsetBuckets[$high][$wordIdx] ?? 0) | $bits;
                }
            }
        }

        return $result;
    }

    public function difference(self $other): self
    {
        $result = new self();

        foreach ($this->sparseBuckets as $high => $bucket) {
            if (isset($other->bitsetBuckets[$high])) {
                $diff = [];
                $otherWords = $other->bitsetBuckets[$high];
                foreach ($bucket as $low => $_) {
                    $word = $low >> 6;
                    $mask = 1 << ($low & 63);
                    if ((($otherWords[$word] ?? 0) & $mask) === 0) {
                        $diff[$low] = true;
                    }
                }
                if ($diff !== []) {
                    $result->sparseBuckets[$high] = $diff;
                }
            } elseif (isset($other->sparseBuckets[$high])) {
                $diff = array_diff_key($bucket, $other->sparseBuckets[$high]);
                if ($diff !== []) {
                    $result->sparseBuckets[$high] = $diff;
                }
            } else {
                $result->sparseBuckets[$high] = $bucket;
            }
        }

        foreach ($this->bitsetBuckets as $high => $words) {
            if (isset($other->bitsetBuckets[$high])) {
                $diffWords = [];
                $otherWords = $other->bitsetBuckets[$high];
                foreach ($words as $wordIdx => $bits) {
                    $masked = $bits & ~($otherWords[$wordIdx] ?? 0);
                    if ($masked !== 0) {
                        $diffWords[$wordIdx] = $masked;
                    }
                }
                if ($diffWords !== []) {
                    $result->bitsetBuckets[$high] = $diffWords;
                }
            } elseif (isset($other->sparseBuckets[$high])) {
                $diffWords = $words;
                foreach ($other->sparseBuckets[$high] as $low => $_) {
                    $word = $low >> 6;
                    $mask = 1 << ($low & 63);
                    if (isset($diffWords[$word])) {
                        $diffWords[$word] &= ~$mask;
                        if ($diffWords[$word] === 0) {
                            unset($diffWords[$word]);
                        }
                    }
                }
                if ($diffWords !== []) {
                    $result->bitsetBuckets[$high] = $diffWords;
                }
            } else {
                $result->bitsetBuckets[$high] = $words;
            }
        }

        return $result;
    }

    /**
     * @return list<int>
     */
    public function toArray(): array
    {
        $highKeys = $this->highKeys();
        sort($highKeys, SORT_NUMERIC);

        $result = [];
        foreach ($highKeys as $high) {
            $base = $high << 16;

            if (isset($this->sparseBuckets[$high])) {
                $lows = array_keys($this->sparseBuckets[$high]);
                sort($lows, SORT_NUMERIC);
                foreach ($lows as $low) {
                    $result[] = $base | $low;
                }
                continue;
            }

            $words = $this->bitsetBuckets[$high];
            ksort($words, SORT_NUMERIC);
            foreach ($words as $wordIdx => $bits) {
                $wordBase = $wordIdx << 6;
                for ($bit = 0; $bit < 64; $bit++) {
                    if (($bits & (1 << $bit)) !== 0) {
                        $result[] = $base | ($wordBase | $bit);
                    }
                }
            }
        }

        return $result;
    }

    /**
     * @param list<self> $bitmaps
     */
    public static function intersectAll(array $bitmaps): self
    {
        if ($bitmaps === []) {
            return new self();
        }

        $ordered = $bitmaps;
        usort(
            $ordered,
            static fn (self $a, self $b): int => $a->cardinality() <=> $b->cardinality()
        );

        $acc = $ordered[0];
        $count = count($ordered);
        for ($i = 1; $i < $count; $i++) {
            $acc = $acc->intersect($ordered[$i]);
            if ($acc->cardinality() === 0) {
                return $acc;
            }
        }

        return $acc;
    }

    /**
     * @return list<int>
     */
    private function highKeys(): array
    {
        return array_values(array_unique(array_merge(
            array_keys($this->sparseBuckets),
            array_keys($this->bitsetBuckets)
        )));
    }

    private function promoteBucketToBitset(int $high): void
    {
        $words = $this->bitsetBuckets[$high] ?? [];
        foreach ($this->sparseBuckets[$high] ?? [] as $low => $_) {
            $word = $low >> 6;
            $mask = 1 << ($low & 63);
            $words[$word] = ($words[$word] ?? 0) | $mask;
        }
        $this->bitsetBuckets[$high] = $words;
        unset($this->sparseBuckets[$high]);
    }

    private static function popcount64(int $value): int
    {
        $count = 0;
        if ($value < 0) {
            $count = 1;
            $value &= PHP_INT_MAX;
        }

        while ($value !== 0) {
            $value &= ($value - 1);
            $count++;
        }

        return $count;
    }
}
