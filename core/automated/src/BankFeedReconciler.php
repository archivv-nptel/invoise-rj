<?php

declare(strict_types=1);

namespace Core\Automated;

final class BankFeedReconciler
{
    /**
     * @param list<array{id: string, amount_cents: int, currency: string, reference: string, booked_at: string}> $transactions
     * @param list<array{id: string, invoice_number: string, amount_cents: int, currency: string, issued_at: string}> $invoices
     * @return array{
     *     matched: list<array<string, mixed>>,
     *     unmatched_transactions: list<array<string, mixed>>,
     *     unmatched_invoices: list<array<string, mixed>>,
     *     summary: array{
     *         total_transactions: int,
     *         total_invoices: int,
     *         matched_count: int,
     *         total_matched_cents: int,
     *         match_rate: float
     *     }
     * }
     */
    public function reconcile(array $transactions, array $invoices, int $dateToleranceDays = 5): array
    {
        $tolerance = max(0, $dateToleranceDays);

        /** @var array<string, array{id: string, amount_cents: int, currency: string, reference: string, booked_at: string}> $txById */
        $txById = [];
        /** @var array<string, ?int> $txDays */
        $txDays = [];
        foreach ($transactions as $tx) {
            $txById[$tx['id']] = $tx;
            $txDays[$tx['id']] = $this->parseDateDays($tx['booked_at']);
        }

        /** @var array<string, array{id: string, invoice_number: string, amount_cents: int, currency: string, issued_at: string}> $invById */
        $invById = [];
        /** @var array<string, ?int> $invDays */
        $invDays = [];
        foreach ($invoices as $inv) {
            $invById[$inv['id']] = $inv;
            $invDays[$inv['id']] = $this->parseDateDays($inv['issued_at']);
        }

        /** @var list<array{transaction_id: string, invoice_id: string, confidence: float, match_type: string}> $candidates */
        $candidates = [];
        foreach ($transactions as $tx) {
            $txCurrency = strtoupper(trim($tx['currency']));
            $txRef = strtoupper(trim($tx['reference']));
            $txDay = $txDays[$tx['id']];

            foreach ($invoices as $inv) {
                if ($tx['amount_cents'] !== $inv['amount_cents']) {
                    continue;
                }

                if ($txCurrency !== strtoupper(trim($inv['currency']))) {
                    continue;
                }

                $invNumber = strtoupper(trim($inv['invoice_number']));
                if ($txRef !== '' && $txRef === $invNumber) {
                    $candidates[] = [
                        'transaction_id' => $tx['id'],
                        'invoice_id' => $inv['id'],
                        'confidence' => 1.0,
                        'match_type' => 'exact_reference',
                    ];
                    continue;
                }

                $invDay = $invDays[$inv['id']];
                if ($txDay !== null && $invDay !== null && abs($txDay - $invDay) <= $tolerance) {
                    $candidates[] = [
                        'transaction_id' => $tx['id'],
                        'invoice_id' => $inv['id'],
                        'confidence' => 0.85,
                        'match_type' => 'amount_date',
                    ];
                }
            }
        }

        usort(
            $candidates,
            static function (array $a, array $b): int {
                $confCmp = $b['confidence'] <=> $a['confidence'];
                if ($confCmp !== 0) {
                    return $confCmp;
                }

                $txCmp = strcmp($a['transaction_id'], $b['transaction_id']);
                if ($txCmp !== 0) {
                    return $txCmp;
                }

                return strcmp($a['invoice_id'], $b['invoice_id']);
            },
        );

        /** @var array<string, bool> $usedTransactions */
        $usedTransactions = [];
        /** @var array<string, bool> $usedInvoices */
        $usedInvoices = [];
        /** @var list<array<string, mixed>> $matched */
        $matched = [];
        $totalMatchedCents = 0;

        foreach ($candidates as $candidate) {
            $txId = $candidate['transaction_id'];
            $invId = $candidate['invoice_id'];
            if (isset($usedTransactions[$txId]) || isset($usedInvoices[$invId])) {
                continue;
            }

            $usedTransactions[$txId] = true;
            $usedInvoices[$invId] = true;
            $tx = $txById[$txId];
            $inv = $invById[$invId];
            $totalMatchedCents += $tx['amount_cents'];

            $matched[] = [
                'transaction_id' => $txId,
                'invoice_id' => $invId,
                'invoice_number' => $inv['invoice_number'],
                'amount_cents' => $tx['amount_cents'],
                'currency' => strtoupper(trim($tx['currency'])),
                'confidence' => $candidate['confidence'],
                'match_type' => $candidate['match_type'],
            ];
        }

        /** @var list<array<string, mixed>> $unmatchedTransactions */
        $unmatchedTransactions = [];
        foreach ($transactions as $tx) {
            if (!isset($usedTransactions[$tx['id']])) {
                $unmatchedTransactions[] = $tx;
            }
        }

        /** @var list<array<string, mixed>> $unmatchedInvoices */
        $unmatchedInvoices = [];
        foreach ($invoices as $inv) {
            if (!isset($usedInvoices[$inv['id']])) {
                $unmatchedInvoices[] = $inv;
            }
        }

        $totalTransactions = count($transactions);
        $totalInvoices = count($invoices);
        $matchedCount = count($matched);
        $matchRate = $totalTransactions > 0 ? round($matchedCount / $totalTransactions, 4) : 0.0;

        return [
            'matched' => $matched,
            'unmatched_transactions' => $unmatchedTransactions,
            'unmatched_invoices' => $unmatchedInvoices,
            'summary' => [
                'total_transactions' => $totalTransactions,
                'total_invoices' => $totalInvoices,
                'matched_count' => $matchedCount,
                'total_matched_cents' => $totalMatchedCents,
                'match_rate' => $matchRate,
            ],
        ];
    }

    private function parseDateDays(string $date): ?int
    {
        $parsed = \DateTimeImmutable::createFromFormat('!Y-m-d', trim($date), new \DateTimeZone('UTC'));
        if ($parsed === false) {
            return null;
        }

        return intdiv($parsed->getTimestamp(), 86400);
    }
}
