<?php

declare(strict_types=1);

namespace Core\R26;

class ConfidenceCalibrator
{
    private const RAW_WEIGHT = 0.65;
    private const GROUNDING_WEIGHT = 0.35;
    private const PLATT_SLOPE = 1.05;
    private const PLATT_INTERCEPT = 0.05;
    private const TEMPERATURE_PRIMARY = 1.10;
    private const TEMPERATURE_FALLBACK = 1.35;
    private const SCHEMA_NON_COMPLIANT_MULTIPLIER = 0.45;
    private const FALLBACK_CONFIDENCE_CAP = 0.88;
    private const HIGH_BAND_THRESHOLD = 0.85;
    private const MEDIUM_BAND_THRESHOLD = 0.65;
    private const AUTO_APPROVE_GROUNDING_FLOOR = 0.80;

    /**
     * @return array{
     *     raw_score: float,
     *     calibrated_confidence: float,
     *     calibration_band: 'HIGH'|'MEDIUM'|'LOW',
     *     auto_approve_eligible: bool
     * }
     */
    public function calibrate(
        float $rawScore,
        float $groundedRatio,
        bool $schemaCompliant,
        bool $usedFallback
    ): array {
        $clampedRaw = $this->clampUnit($rawScore);
        $clampedGrounded = $this->clampUnit($groundedRatio);

        $combined = (self::RAW_WEIGHT * $clampedRaw) + (self::GROUNDING_WEIGHT * $clampedGrounded);
        $safeProbability = min(0.9999, max(0.0001, $combined));
        $logit = log($safeProbability / (1.0 - $safeProbability));

        $temperature = $usedFallback ? self::TEMPERATURE_FALLBACK : self::TEMPERATURE_PRIMARY;
        $scaledLogit = (self::PLATT_SLOPE * ($logit / $temperature)) + self::PLATT_INTERCEPT;
        $calibrated = 1.0 / (1.0 + exp(-$scaledLogit));

        if (!$schemaCompliant) {
            $calibrated *= self::SCHEMA_NON_COMPLIANT_MULTIPLIER;
        }

        if ($usedFallback) {
            $calibrated = min($calibrated, self::FALLBACK_CONFIDENCE_CAP);
        }

        $calibratedRounded = round($this->clampUnit($calibrated), 4);

        if ($calibratedRounded >= self::HIGH_BAND_THRESHOLD) {
            $band = 'HIGH';
        } elseif ($calibratedRounded >= self::MEDIUM_BAND_THRESHOLD) {
            $band = 'MEDIUM';
        } else {
            $band = 'LOW';
        }

        $autoApproveEligible = $schemaCompliant
            && !$usedFallback
            && $clampedGrounded >= self::AUTO_APPROVE_GROUNDING_FLOOR
            && $calibratedRounded >= self::HIGH_BAND_THRESHOLD;

        return [
            'raw_score' => round($clampedRaw, 4),
            'calibrated_confidence' => $calibratedRounded,
            'calibration_band' => $band,
            'auto_approve_eligible' => $autoApproveEligible,
        ];
    }

    private function clampUnit(float $value): float
    {
        if (is_nan($value) || is_infinite($value)) {
            return 0.0;
        }

        return min(1.0, max(0.0, $value));
    }
}
