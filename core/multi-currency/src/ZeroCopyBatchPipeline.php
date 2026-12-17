<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Zero-copy generator-based batch streaming pipeline with adaptive memory backpressure.
 */
final class ZeroCopyBatchPipeline
{
    public const MIN_WINDOW_SIZE = 8;

    public const MAX_WINDOW_SIZE = 256;

    public const DEFAULT_WINDOW_SIZE = 64;

    public const DEFAULT_MEMORY_SOFT_CEILING_BYTES = 134217728;

    /**
     * Streams bounded windows from any iterable without cloning the full input collection.
     *
     * @template TItem
     * @param iterable<mixed, TItem> $items
     * @return \Generator<int, array{
     *     window_index: int,
     *     window_size: int,
     *     backpressure_throttled: bool,
     *     memory_bytes: int,
     *     items: list<TItem>
     * }>
     */
    public function streamWindows(
        iterable $items,
        int $requestedWindowSize = self::DEFAULT_WINDOW_SIZE,
        int $memorySoftCeilingBytes = self::DEFAULT_MEMORY_SOFT_CEILING_BYTES
    ): \Generator {
        $baseWindow = max(self::MIN_WINDOW_SIZE, min(self::MAX_WINDOW_SIZE, $requestedWindowSize));
        $buffer = [];
        $windowIndex = 0;

        [$targetWindow, $throttled, $memoryBytes] = $this->evaluateWindowBudget(
            $baseWindow,
            $memorySoftCeilingBytes
        );

        foreach ($items as $item) {
            $buffer[] = $item;

            if (count($buffer) >= $targetWindow) {
                $currentMemory = memory_get_usage(true);
                yield [
                    'window_index' => $windowIndex,
                    'window_size' => count($buffer),
                    'backpressure_throttled' => $throttled,
                    'memory_bytes' => $currentMemory,
                    'items' => $buffer,
                ];

                $windowIndex++;
                $buffer = [];

                [$targetWindow, $throttled, $memoryBytes] = $this->evaluateWindowBudget(
                    $baseWindow,
                    $memorySoftCeilingBytes
                );
            }
        }

        if ($buffer !== []) {
            $currentMemory = memory_get_usage(true);
            yield [
                'window_index' => $windowIndex,
                'window_size' => count($buffer),
                'backpressure_throttled' => $throttled,
                'memory_bytes' => max($memoryBytes, $currentMemory),
                'items' => $buffer,
            ];
        }
    }

    /**
     * @return array{0: int, 1: bool, 2: int}
     */
    private function evaluateWindowBudget(int $baseWindow, int $memorySoftCeilingBytes): array
    {
        $memoryBytes = memory_get_usage(true);

        if ($memorySoftCeilingBytes <= 0) {
            return [$baseWindow, false, $memoryBytes];
        }

        $utilization = $memoryBytes / $memorySoftCeilingBytes;

        if ($utilization >= 0.90) {
            $shrunk = max(self::MIN_WINDOW_SIZE, (int) floor($baseWindow / 4));
            return [$shrunk, true, $memoryBytes];
        }

        if ($utilization >= 0.75) {
            $shrunk = max(self::MIN_WINDOW_SIZE, (int) floor($baseWindow / 2));
            return [$shrunk, true, $memoryBytes];
        }

        return [$baseWindow, false, $memoryBytes];
    }
}
