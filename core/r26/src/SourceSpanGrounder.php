<?php

declare(strict_types=1);

namespace Core\R26;

class SourceSpanGrounder
{
    /**
     * @param array<string, mixed> $extractedFields
     * @return array{
     *     spans: list<array{
     *         field: string,
     *         value: string,
     *         start_offset: int,
     *         end_offset: int,
     *         excerpt: string,
     *         span_sha256: string,
     *         verified: bool
     *     }>,
     *     grounded_ratio: float,
     *     all_verified: bool
     * }
     */
    public function ground(string $sourceText, array $extractedFields): array
    {
        $flatFields = $this->flattenFields($extractedFields);
        $spans = [];
        $verifiedCount = 0;

        foreach ($flatFields as $fieldName => $rawValue) {
            $match = $this->locateInSource($sourceText, $rawValue);

            if ($match !== null) {
                $startOffset = $match['start_offset'];
                $endOffset = $match['end_offset'];
                $excerpt = substr($sourceText, $startOffset, $endOffset - $startOffset);
                $spanSha256 = hash('sha256', $excerpt);

                $span = [
                    'field' => $fieldName,
                    'value' => $rawValue,
                    'start_offset' => $startOffset,
                    'end_offset' => $endOffset,
                    'excerpt' => $excerpt,
                    'span_sha256' => $spanSha256,
                    'verified' => false,
                ];
                $span['verified'] = $this->verifySpan($sourceText, $span);
            } else {
                $span = [
                    'field' => $fieldName,
                    'value' => $rawValue,
                    'start_offset' => -1,
                    'end_offset' => -1,
                    'excerpt' => '',
                    'span_sha256' => hash('sha256', ''),
                    'verified' => false,
                ];
            }

            if ($span['verified']) {
                $verifiedCount++;
            }

            $spans[] = $span;
        }

        $totalSpans = count($spans);
        $groundedRatio = $totalSpans > 0 ? round($verifiedCount / $totalSpans, 4) : 0.0;
        $allVerified = $totalSpans > 0 && $verifiedCount === $totalSpans;

        return [
            'spans' => $spans,
            'grounded_ratio' => $groundedRatio,
            'all_verified' => $allVerified,
        ];
    }

    /**
     * @param array<string, mixed> $span
     */
    public function verifySpan(string $sourceText, array $span): bool
    {
        $startOffset = $span['start_offset'] ?? null;
        $endOffset = $span['end_offset'] ?? null;
        $excerpt = $span['excerpt'] ?? null;
        $spanSha256 = $span['span_sha256'] ?? null;

        if (
            !is_int($startOffset)
            || !is_int($endOffset)
            || !is_string($excerpt)
            || !is_string($spanSha256)
        ) {
            return false;
        }

        $sourceLength = strlen($sourceText);
        if ($startOffset < 0 || $endOffset <= $startOffset || $endOffset > $sourceLength) {
            return false;
        }

        $actualExcerpt = substr($sourceText, $startOffset, $endOffset - $startOffset);
        if (!hash_equals($excerpt, $actualExcerpt)) {
            return false;
        }

        return hash_equals($spanSha256, hash('sha256', $actualExcerpt));
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, string>
     */
    private function flattenFields(array $fields, string $prefix = ''): array
    {
        $result = [];

        foreach ($fields as $key => $value) {
            $fieldPath = $prefix === '' ? (string) $key : $prefix . '.' . (string) $key;

            if (is_array($value)) {
                foreach ($this->flattenFields($value, $fieldPath) as $nestedKey => $nestedValue) {
                    $result[$nestedKey] = $nestedValue;
                }
                continue;
            }

            if (is_string($value)) {
                $trimmed = trim($value);
                if ($trimmed !== '') {
                    $result[$fieldPath] = $trimmed;
                }
                continue;
            }

            if (is_int($value) || is_float($value)) {
                $result[$fieldPath] = (string) $value;
            }
        }

        return $result;
    }

    /**
     * @return ?array{start_offset: int, end_offset: int}
     */
    private function locateInSource(string $sourceText, string $needle): ?array
    {
        if ($sourceText === '' || $needle === '') {
            return null;
        }

        $candidates = [$needle];

        if (is_numeric($needle)) {
            $numeric = (float) $needle;
            $candidates[] = number_format($numeric, 2, '.', '');
            $candidates[] = number_format($numeric, 2, '.', ',');
            if ((float) ((int) $numeric) === $numeric) {
                $candidates[] = (string) ((int) $numeric);
                $candidates[] = number_format((int) $numeric, 0, '.', ',');
            }
        }

        $uniqueCandidates = array_values(array_unique($candidates));

        foreach ($uniqueCandidates as $candidate) {
            if ($candidate === '') {
                continue;
            }

            $exactPos = strpos($sourceText, $candidate);
            if ($exactPos !== false) {
                return [
                    'start_offset' => $exactPos,
                    'end_offset' => $exactPos + strlen($candidate),
                ];
            }
        }

        foreach ($uniqueCandidates as $candidate) {
            if ($candidate === '') {
                continue;
            }

            $insensitivePos = stripos($sourceText, $candidate);
            if ($insensitivePos !== false) {
                return [
                    'start_offset' => $insensitivePos,
                    'end_offset' => $insensitivePos + strlen($candidate),
                ];
            }
        }

        return null;
    }
}
