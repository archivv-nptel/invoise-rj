<?php

declare(strict_types=1);

namespace Api\Mcp;

final class HitlApprovalStateMachine
{
    public const STATUS_PENDING_APPROVAL = 'PENDING_APPROVAL';
    public const STATUS_APPROVED = 'APPROVED';
    public const STATUS_REJECTED = 'REJECTED';
    public const STATUS_EXECUTED = 'EXECUTED';
    public const STATUS_DEGRADED_FALLBACK = 'DEGRADED_FALLBACK';

    /** @var array<string, list<string>> */
    private const TRANSITIONS = [
        self::STATUS_PENDING_APPROVAL => [
            self::STATUS_APPROVED,
            self::STATUS_REJECTED,
            self::STATUS_DEGRADED_FALLBACK,
        ],
        self::STATUS_APPROVED => [
            self::STATUS_EXECUTED,
            self::STATUS_DEGRADED_FALLBACK,
        ],
        self::STATUS_REJECTED => [],
        self::STATUS_EXECUTED => [],
        self::STATUS_DEGRADED_FALLBACK => [],
    ];

    public function canTransition(string $from, string $to): bool
    {
        if (!array_key_exists($from, self::TRANSITIONS)) {
            return false;
        }

        return in_array($to, self::TRANSITIONS[$from], true);
    }

    public function assertTransition(string $from, string $to): void
    {
        if (!$this->canTransition($from, $to)) {
            throw DomainException::conflict(
                'INVALID_STATE_TRANSITION',
                sprintf('Cannot transition MCP invocation from %s to %s.', $from, $to),
                ['from' => $from, 'to' => $to]
            );
        }
    }

    public function initialStatus(bool $requiresHitl, bool $degraded = false): string
    {
        if ($degraded) {
            return self::STATUS_DEGRADED_FALLBACK;
        }

        return $requiresHitl ? self::STATUS_PENDING_APPROVAL : self::STATUS_EXECUTED;
    }

    public function targetForDecision(string $currentStatus, string $decision): string
    {
        $normalized = strtolower(trim($decision));
        if ($normalized === 'approve') {
            $this->assertTransition($currentStatus, self::STATUS_APPROVED);

            return self::STATUS_APPROVED;
        }

        if ($normalized === 'reject') {
            $this->assertTransition($currentStatus, self::STATUS_REJECTED);

            return self::STATUS_REJECTED;
        }

        throw DomainException::validation(
            'INVALID_APPROVAL_DECISION',
            'Approval decision must be either "approve" or "reject".',
            ['decision' => $decision]
        );
    }

    public function isTerminal(string $status): bool
    {
        return array_key_exists($status, self::TRANSITIONS) && self::TRANSITIONS[$status] === [];
    }
}
