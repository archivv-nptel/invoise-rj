<?php

declare(strict_types=1);

namespace Core\Recurring;

final class DunningPolicyEngine
{
    public const STAGE_GRACE_PERIOD = 'GRACE_PERIOD';
    public const STAGE_RETRY_1 = 'RETRY_1';
    public const STAGE_RETRY_2 = 'RETRY_2';
    public const STAGE_RETRY_3 = 'RETRY_3';
    public const STAGE_PAST_DUE = 'PAST_DUE';
    public const STAGE_SUSPENDED = 'SUSPENDED';
    public const STAGE_RECOVERED = 'RECOVERED';
    public const STAGE_CANCELLED = 'CANCELLED';

    /** @var list<int> */
    public const DEFAULT_RETRY_SCHEDULE_DAYS = [1, 3, 7, 14];

    /** @var list<string> */
    public const DEFAULT_HARD_DECLINE_CODES = [
        'stolen_card',
        'lost_card',
        'fraudulent',
        'account_closed',
        'hard_decline',
        'invalid_account',
        'pickup_card',
    ];

    /** @var list<string> */
    public const DEFAULT_SOFT_DECLINE_CODES = [
        'insufficient_funds',
        'try_again_later',
        'do_not_honor',
        'soft_decline',
        'issuer_unavailable',
        'processing_error',
    ];

    /**
     * @param array<string, mixed> $subscription
     * @param array<string, mixed> $policy
     * @return array{
     *     dunning_stage: string,
     *     next_retry_at_offset_hours: int,
     *     action: string,
     *     overage_amount: string,
     *     should_notify: bool,
     *     bank_rule_matched: bool
     * }
     */
    public function evaluate(array $subscription, array $policy = []): array
    {
        $retryScheduleDays = $this->resolveRetrySchedule($policy);
        $gracePeriodDays = isset($policy['grace_period_days']) && is_numeric($policy['grace_period_days'])
            ? max(0, (int) $policy['grace_period_days'])
            : 3;
        $autoSuspendAfterDays = isset($policy['auto_suspend_after_days']) && is_numeric($policy['auto_suspend_after_days'])
            ? max(1, (int) $policy['auto_suspend_after_days'])
            : 14;

        $hardDeclineCodes = $this->resolveCodeList($policy['hard_decline_codes'] ?? null, self::DEFAULT_HARD_DECLINE_CODES);
        $softDeclineCodes = $this->resolveCodeList($policy['soft_decline_codes'] ?? null, self::DEFAULT_SOFT_DECLINE_CODES);

        $overageAmount = $this->calculateOverageAmount($subscription);

        $status = strtoupper(trim((string) ($subscription['status'] ?? 'ACTIVE')));
        $failedAttempts = isset($subscription['failed_attempts']) && is_numeric($subscription['failed_attempts'])
            ? max(0, (int) $subscription['failed_attempts'])
            : (isset($subscription['dunning_attempts']) && is_numeric($subscription['dunning_attempts'])
                ? max(0, (int) $subscription['dunning_attempts'])
                : 0);
        $daysPastDue = isset($subscription['days_past_due']) && is_numeric($subscription['days_past_due'])
            ? max(0, (int) $subscription['days_past_due'])
            : 0;
        $paymentRecovered = (bool) ($subscription['payment_recovered'] ?? false);

        $rawDeclineCode = $subscription['bank_decline_code'] ?? $subscription['decline_code'] ?? '';
        $declineCode = strtolower(trim(is_string($rawDeclineCode) ? $rawDeclineCode : ''));

        $isHardDecline = $declineCode !== '' && in_array($declineCode, $hardDeclineCodes, true);
        $isSoftDecline = $declineCode !== '' && in_array($declineCode, $softDeclineCodes, true);
        $bankRuleMatched = $isHardDecline || $isSoftDecline;

        if ($status === self::STAGE_CANCELLED) {
            return [
                'dunning_stage' => self::STAGE_CANCELLED,
                'next_retry_at_offset_hours' => 0,
                'action' => 'NOOP_CANCELLED',
                'overage_amount' => $overageAmount,
                'should_notify' => false,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($paymentRecovered || $status === self::STAGE_RECOVERED) {
            return [
                'dunning_stage' => self::STAGE_RECOVERED,
                'next_retry_at_offset_hours' => 0,
                'action' => 'RESTORE_SUBSCRIPTION',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($isHardDecline) {
            return [
                'dunning_stage' => self::STAGE_SUSPENDED,
                'next_retry_at_offset_hours' => 0,
                'action' => 'SUSPEND_HARD_DECLINE',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => true,
            ];
        }

        if ($failedAttempts === 0 && $daysPastDue === 0) {
            return [
                'dunning_stage' => self::STAGE_GRACE_PERIOD,
                'next_retry_at_offset_hours' => $retryScheduleDays[0] * 24,
                'action' => 'MONITOR_GRACE_PERIOD',
                'overage_amount' => $overageAmount,
                'should_notify' => false,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($failedAttempts === 0 && $daysPastDue <= $gracePeriodDays) {
            return [
                'dunning_stage' => self::STAGE_GRACE_PERIOD,
                'next_retry_at_offset_hours' => $retryScheduleDays[0] * 24,
                'action' => 'SCHEDULE_INITIAL_RETRY',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($daysPastDue >= $autoSuspendAfterDays || $failedAttempts >= max(4, count($retryScheduleDays) + 1)) {
            return [
                'dunning_stage' => self::STAGE_SUSPENDED,
                'next_retry_at_offset_hours' => 0,
                'action' => 'SUSPEND_SUBSCRIPTION',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($failedAttempts === 1) {
            $days = $retryScheduleDays[1] ?? $retryScheduleDays[0];

            return [
                'dunning_stage' => self::STAGE_RETRY_1,
                'next_retry_at_offset_hours' => $days * 24,
                'action' => 'RETRY_PAYMENT',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($failedAttempts === 2) {
            $days = $retryScheduleDays[2] ?? $retryScheduleDays[count($retryScheduleDays) - 1];

            return [
                'dunning_stage' => self::STAGE_RETRY_2,
                'next_retry_at_offset_hours' => $days * 24,
                'action' => 'RETRY_PAYMENT',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        if ($failedAttempts === 3) {
            $days = $retryScheduleDays[3] ?? $retryScheduleDays[count($retryScheduleDays) - 1];

            return [
                'dunning_stage' => self::STAGE_RETRY_3,
                'next_retry_at_offset_hours' => $days * 24,
                'action' => 'FINAL_RETRY_PAYMENT',
                'overage_amount' => $overageAmount,
                'should_notify' => true,
                'bank_rule_matched' => $bankRuleMatched,
            ];
        }

        $fallbackDays = $retryScheduleDays[count($retryScheduleDays) - 1];

        return [
            'dunning_stage' => self::STAGE_PAST_DUE,
            'next_retry_at_offset_hours' => $fallbackDays * 24,
            'action' => 'ESCALATE_PAST_DUE',
            'overage_amount' => $overageAmount,
            'should_notify' => true,
            'bank_rule_matched' => $bankRuleMatched,
        ];
    }

    /**
     * @param array<string, mixed> $subscription
     */
    private function calculateOverageAmount(array $subscription): string
    {
        $usageUnits = $this->toDecimal(
            $subscription['usage_units'] ?? $subscription['recorded_usage'] ?? '0',
            4
        );
        $includedUnits = $this->toDecimal(
            $subscription['included_units'] ?? $subscription['plan_included_units'] ?? '0',
            4
        );
        $unitPrice = $this->toDecimal(
            $subscription['overage_unit_price'] ?? $subscription['unit_price'] ?? '0',
            4
        );

        if (bccomp($usageUnits, $includedUnits, 4) <= 0 || bccomp($unitPrice, '0.0000', 4) <= 0) {
            return '0.00';
        }

        $overageUnits = bcsub($usageUnits, $includedUnits, 4);

        return bcmul($overageUnits, $unitPrice, 2);
    }

    /**
     * @param array<string, mixed> $policy
     * @return list<int>
     */
    private function resolveRetrySchedule(array $policy): array
    {
        $raw = $policy['retry_schedule_days'] ?? null;
        if (!is_array($raw) || $raw === []) {
            return self::DEFAULT_RETRY_SCHEDULE_DAYS;
        }

        $schedule = [];
        foreach ($raw as $day) {
            if (is_numeric($day) && (int) $day > 0) {
                $schedule[] = (int) $day;
            }
        }

        return $schedule !== [] ? $schedule : self::DEFAULT_RETRY_SCHEDULE_DAYS;
    }

    /**
     * @param list<string> $default
     * @return list<string>
     */
    private function resolveCodeList(mixed $raw, array $default): array
    {
        if (!is_array($raw)) {
            return $default;
        }

        $codes = [];
        foreach ($raw as $code) {
            if (is_string($code) && trim($code) !== '') {
                $codes[] = strtolower(trim($code));
            }
        }

        return $codes;
    }

    private function toDecimal(mixed $value, int $scale): string
    {
        if (is_int($value)) {
            return bcadd((string) $value, '0', $scale);
        }
        if (is_float($value)) {
            return bcadd(number_format($value, $scale, '.', ''), '0', $scale);
        }
        if (is_string($value) && is_numeric(trim($value))) {
            return bcadd(trim($value), '0', $scale);
        }

        return bcadd('0', '0', $scale);
    }
}
