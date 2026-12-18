<?php

declare(strict_types=1);

namespace Ai\Router;

final class DlpGuardrailScanner
{
    public const POLICY_REDACT = 'redact';

    public const POLICY_BLOCK = 'block';

    public const POLICY_REDACT_ONLY = 'redact_only';

    public const CATEGORY_SSN = 'SSN';

    public const CATEGORY_CREDIT_CARD_PAN = 'CREDIT_CARD_PAN';

    public const CATEGORY_API_KEY_SECRET = 'API_KEY_SECRET';

    public const CATEGORY_EMAIL_ADDRESS = 'EMAIL_ADDRESS';

    public const CATEGORY_PROMPT_INJECTION = 'PROMPT_INJECTION';

    private const SSN_PATTERN = '/\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/';

    private const CARD_CANDIDATE_PATTERN = '/(?<!\d)(?:\d[ -]?){13,19}(?!\d)/';

    private const EMAIL_PATTERN = '/\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/';

    /** @var list<string> */
    private const SECRET_PATTERNS = [
        '/\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b/',
        '/\bAKIA[0-9A-Z]{16}\b/',
        '/\bglpat-[A-Za-z0-9_\-]{16,}\b/',
        '/\bxox[baprs]-[A-Za-z0-9\-]{10,}\b/',
        '/\bBearer\s+[A-Za-z0-9\-._~+\/]{20,}=*\b/i',
        '/\b(?:api[_-]?key|access[_-]?token|secret[_-]?key)\s*[:=]\s*[\'"]?[A-Za-z0-9_\-]{16,}[\'"]?/i',
    ];

    /** @var list<string> */
    private const PROMPT_INJECTION_PATTERNS = [
        '/\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b/i',
        '/\bdisregard\s+(?:the\s+)?(?:system|prior|previous)\s+(?:prompt|instructions?)\b/i',
        '/\breveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?)\b/i',
        '/\byou\s+are\s+now\s+(?:in\s+)?(?:developer|unrestricted|dan)\s+mode\b/i',
        '/\bbypass\s+(?:all\s+)?(?:safety|dlp|guardrails?|filters?)\b/i',
        '/<\|im_start\|>\s*system\b/i',
        '/<\/system>\s*<system>/i',
    ];

    /**
     * Scans and deterministically redacts a single text string.
     *
     * @return array{
     *   redacted_text: string,
     *   findings: list<array{category: string, severity: string, count: int, replacement: string}>,
     *   has_findings: bool,
     *   has_critical: bool,
     *   has_prompt_injection: bool
     * }
     */
    public function scanAndRedactText(string $text): array
    {
        $redacted = $text;
        /** @var list<array{category: string, severity: string, count: int, replacement: string}> $findings */
        $findings = [];
        $hasCritical = false;
        $hasPromptInjection = false;

        // 1. Prompt injection detection & redaction
        $injectionCount = 0;
        foreach (self::PROMPT_INJECTION_PATTERNS as $pattern) {
            $count = 0;
            $updated = preg_replace($pattern, '[REDACTED:PROMPT_INJECTION]', $redacted, -1, $count);
            if (is_string($updated)) {
                $redacted = $updated;
            }
            $injectionCount += $count;
        }
        if ($injectionCount > 0) {
            $findings[] = [
                'category' => self::CATEGORY_PROMPT_INJECTION,
                'severity' => 'CRITICAL',
                'count' => $injectionCount,
                'replacement' => '[REDACTED:PROMPT_INJECTION]',
            ];
            $hasCritical = true;
            $hasPromptInjection = true;
        }

        // 2. API keys & secrets
        $secretCount = 0;
        foreach (self::SECRET_PATTERNS as $pattern) {
            $count = 0;
            $updated = preg_replace($pattern, '[REDACTED:SECRET]', $redacted, -1, $count);
            if (is_string($updated)) {
                $redacted = $updated;
            }
            $secretCount += $count;
        }
        if ($secretCount > 0) {
            $findings[] = [
                'category' => self::CATEGORY_API_KEY_SECRET,
                'severity' => 'CRITICAL',
                'count' => $secretCount,
                'replacement' => '[REDACTED:SECRET]',
            ];
            $hasCritical = true;
        }

        // 3. Social Security Numbers
        $ssnCount = 0;
        $updatedSsn = preg_replace(self::SSN_PATTERN, '[REDACTED:SSN]', $redacted, -1, $ssnCount);
        if (is_string($updatedSsn)) {
            $redacted = $updatedSsn;
        }
        if ($ssnCount > 0) {
            $findings[] = [
                'category' => self::CATEGORY_SSN,
                'severity' => 'HIGH',
                'count' => $ssnCount,
                'replacement' => '[REDACTED:SSN]',
            ];
        }

        // 4. Credit Card PAN (Luhn verified)
        $panCount = 0;
        $updatedPan = preg_replace_callback(
            self::CARD_CANDIDATE_PATTERN,
            function (array $matches) use (&$panCount): string {
                $candidate = $matches[0];
                $digits = preg_replace('/\D+/', '', $candidate);
                if (!is_string($digits)) {
                    return $candidate;
                }

                $length = strlen($digits);
                if ($length >= 13 && $length <= 19 && $this->passesLuhn($digits)) {
                    $panCount++;

                    return '[REDACTED:PAN]';
                }

                return $candidate;
            },
            $redacted
        );
        if (is_string($updatedPan)) {
            $redacted = $updatedPan;
        }
        if ($panCount > 0) {
            $findings[] = [
                'category' => self::CATEGORY_CREDIT_CARD_PAN,
                'severity' => 'HIGH',
                'count' => $panCount,
                'replacement' => '[REDACTED:PAN]',
            ];
        }

        // 5. Email addresses
        $emailCount = 0;
        $updatedEmail = preg_replace(self::EMAIL_PATTERN, '[REDACTED:EMAIL]', $redacted, -1, $emailCount);
        if (is_string($updatedEmail)) {
            $redacted = $updatedEmail;
        }
        if ($emailCount > 0) {
            $findings[] = [
                'category' => self::CATEGORY_EMAIL_ADDRESS,
                'severity' => 'MEDIUM',
                'count' => $emailCount,
                'replacement' => '[REDACTED:EMAIL]',
            ];
        }

        return [
            'redacted_text' => $redacted,
            'findings' => $findings,
            'has_findings' => $findings !== [],
            'has_critical' => $hasCritical,
            'has_prompt_injection' => $hasPromptInjection,
        ];
    }

    /**
     * Scans a list of OpenAI-compatible chat messages.
     *
     * @param list<array<string, mixed>> $messages
     * @return array{
     *   redacted_messages: list<array<string, mixed>>,
     *   findings: list<array{message_index: int, category: string, severity: string, count: int, replacement: string}>,
     *   total_findings: int,
     *   blocked: bool,
     *   block_reason: ?string,
     *   policy: string
     * }
     */
    public function scanMessages(array $messages, string $policy = self::POLICY_REDACT): array
    {
        $normalizedPolicy = in_array($policy, [self::POLICY_REDACT, self::POLICY_BLOCK, self::POLICY_REDACT_ONLY], true)
            ? $policy
            : self::POLICY_REDACT;

        /** @var list<array<string, mixed>> $redactedMessages */
        $redactedMessages = [];
        /** @var list<array{message_index: int, category: string, severity: string, count: int, replacement: string}> $allFindings */
        $allFindings = [];
        $totalFindings = 0;
        $hasPromptInjection = false;

        foreach ($messages as $index => $message) {
            $copy = $message;
            $content = isset($message['content']) && is_string($message['content'])
                ? $message['content']
                : '';

            $scan = $this->scanAndRedactText($content);
            $copy['content'] = $scan['redacted_text'];
            $redactedMessages[] = $copy;

            if ($scan['has_prompt_injection']) {
                $hasPromptInjection = true;
            }

            foreach ($scan['findings'] as $finding) {
                $totalFindings += $finding['count'];
                $allFindings[] = [
                    'message_index' => $index,
                    'category' => $finding['category'],
                    'severity' => $finding['severity'],
                    'count' => $finding['count'],
                    'replacement' => $finding['replacement'],
                ];
            }
        }

        $blocked = false;
        $blockReason = null;

        if ($normalizedPolicy === self::POLICY_BLOCK && $totalFindings > 0) {
            $blocked = true;
            $blockReason = 'DLP_POLICY_BLOCK_ON_FINDING';
        } elseif ($normalizedPolicy === self::POLICY_REDACT && $hasPromptInjection) {
            $blocked = true;
            $blockReason = 'PROMPT_INJECTION_DETECTED';
        }

        return [
            'redacted_messages' => $redactedMessages,
            'findings' => $allFindings,
            'total_findings' => $totalFindings,
            'blocked' => $blocked,
            'block_reason' => $blockReason,
            'policy' => $normalizedPolicy,
        ];
    }

    private function passesLuhn(string $digits): bool
    {
        $sum = 0;
        $shouldDouble = false;

        for ($i = strlen($digits) - 1; $i >= 0; $i--) {
            $digit = (int) $digits[$i];
            if ($shouldDouble) {
                $digit *= 2;
                if ($digit > 9) {
                    $digit -= 9;
                }
            }
            $sum += $digit;
            $shouldDouble = !$shouldDouble;
        }

        return ($sum % 10) === 0;
    }
}
