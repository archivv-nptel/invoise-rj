<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Exact arbitrary-precision decimal arithmetic helpers backed by BCMath.
 */
final class BcMathDecimal
{
    public const SCALE = 8;

    /** @var array<string, int> */
    private const CURRENCY_MINOR_UNITS = [
        'BIF' => 0,
        'CLP' => 0,
        'DJF' => 0,
        'GNF' => 0,
        'ISK' => 0,
        'JPY' => 0,
        'KMF' => 0,
        'KRW' => 0,
        'MGA' => 0,
        'PYG' => 0,
        'RWF' => 0,
        'UGX' => 0,
        'VND' => 0,
        'VUV' => 0,
        'XAF' => 0,
        'XOF' => 0,
        'XPF' => 0,
        'BHD' => 3,
        'IQD' => 3,
        'JOD' => 3,
        'KWD' => 3,
        'LYD' => 3,
        'OMR' => 3,
        'TND' => 3,
    ];

    public static function normalize(string|int|float $value, int $scale = self::SCALE): string
    {
        self::assertScale($scale);

        if (is_int($value)) {
            $raw = (string) $value;
        } elseif (is_float($value)) {
            if (!is_finite($value)) {
                throw new DomainException(
                    'Non-finite floating point value is not allowed in decimal arithmetic.',
                    'INVALID_DECIMAL',
                    422
                );
            }
            $raw = sprintf('%.' . max($scale + 4, 12) . 'F', $value);
            if (str_contains($raw, '.')) {
                $raw = rtrim(rtrim($raw, '0'), '.');
            }
        } else {
            $raw = $value;
        }

        $numeric = self::toNumericString($raw);
        $normalized = bcadd($numeric, '0', $scale);

        return self::normalizeNegativeZero($normalized, $scale);
    }

    public static function add(string $a, string $b, int $scale = self::SCALE): string
    {
        self::assertScale($scale);
        $result = bcadd(self::toNumericString($a), self::toNumericString($b), $scale);

        return self::normalizeNegativeZero($result, $scale);
    }

    public static function sub(string $a, string $b, int $scale = self::SCALE): string
    {
        self::assertScale($scale);
        $result = bcsub(self::toNumericString($a), self::toNumericString($b), $scale);

        return self::normalizeNegativeZero($result, $scale);
    }

    public static function mul(string $a, string $b, int $scale = self::SCALE): string
    {
        self::assertScale($scale);
        $result = bcmul(self::toNumericString($a), self::toNumericString($b), $scale);

        return self::normalizeNegativeZero($result, $scale);
    }

    public static function div(string $a, string $b, int $scale = self::SCALE): string
    {
        self::assertScale($scale);
        $left = self::toNumericString($a);
        $right = self::toNumericString($b);

        if (bccomp($right, '0', max($scale, self::SCALE)) === 0) {
            throw new DomainException(
                'Division by zero in decimal arithmetic.',
                'DIVISION_BY_ZERO',
                422
            );
        }

        $result = bcdiv($left, $right, $scale);

        return self::normalizeNegativeZero($result, $scale);
    }

    public static function roundHalfUp(string $value, int $decimals): string
    {
        self::assertScale($decimals);
        $workScale = max($decimals + 6, self::SCALE);
        $numeric = self::toNumericString($value);
        $normalized = bcadd($numeric, '0', $workScale);

        $halfStepRaw = $decimals === 0
            ? '0.5'
            : '0.' . str_repeat('0', $decimals) . '5';
        $halfStep = self::toNumericString($halfStepRaw);

        if (bccomp($normalized, '0', $workScale) < 0) {
            $rounded = bcsub($normalized, $halfStep, $decimals);
        } else {
            $rounded = bcadd($normalized, $halfStep, $decimals);
        }

        return self::normalizeNegativeZero($rounded, $decimals);
    }

    public static function compare(string $a, string $b, int $scale = self::SCALE): int
    {
        self::assertScale($scale);

        return bccomp(self::toNumericString($a), self::toNumericString($b), $scale);
    }

    public static function minorUnitsForCurrency(string $currency): int
    {
        $code = strtoupper(trim($currency));

        return self::CURRENCY_MINOR_UNITS[$code] ?? 2;
    }

    private static function assertScale(int $scale): void
    {
        if ($scale < 0 || $scale > 32) {
            throw new DomainException(
                sprintf('Decimal scale %d is out of allowed bounds [0, 32].', $scale),
                'INVALID_DECIMAL_SCALE',
                422,
                ['scale' => $scale]
            );
        }
    }

    /**
     * @return numeric-string
     */
    private static function toNumericString(string $value): string
    {
        $trimmed = trim($value);
        if (preg_match('/^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/', $trimmed) !== 1) {
            throw new DomainException(
                sprintf('Invalid decimal numeric value: %s', $value),
                'INVALID_DECIMAL',
                422,
                ['value' => $value]
            );
        }

        if (str_starts_with($trimmed, '+')) {
            $trimmed = substr($trimmed, 1);
        }
        if (str_starts_with($trimmed, '.')) {
            $trimmed = '0' . $trimmed;
        } elseif (str_starts_with($trimmed, '-.')) {
            $trimmed = '-0' . substr($trimmed, 1);
        }

        /** @var numeric-string $trimmed */
        return $trimmed;
    }

    private static function normalizeNegativeZero(string $value, int $scale): string
    {
        /** @var numeric-string $value */
        if (bccomp($value, '0', $scale) === 0) {
            return bcadd('0', '0', $scale);
        }

        return $value;
    }
}
