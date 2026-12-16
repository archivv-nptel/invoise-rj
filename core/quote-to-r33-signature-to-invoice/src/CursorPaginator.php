<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

use JsonException;

final class CursorPaginator
{
    private string $signingSecret;

    public function __construct(string $signingSecret = 'r20-f06-default-cursor-secret')
    {
        if ($signingSecret === '') {
            throw DomainException::validation('Cursor signing secret must not be empty.');
        }

        $this->signingSecret = $signingSecret;
    }

    /**
     * @param array<string, mixed> $cursorData
     */
    public function encode(array $cursorData): string
    {
        try {
            $json = json_encode($cursorData, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw DomainException::validation('Unable to encode cursor payload.', [
                'reason' => $e->getMessage(),
            ]);
        }

        $payloadEncoded = self::base64UrlEncode($json);
        $signature = hash_hmac('sha256', $payloadEncoded, $this->signingSecret, true);
        $signatureEncoded = self::base64UrlEncode($signature);

        return $payloadEncoded . '.' . $signatureEncoded;
    }

    /**
     * @return array<string, mixed>
     */
    public function decode(string $cursor): array
    {
        $parts = explode('.', $cursor);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            throw DomainException::validation('Invalid or tampered cursor');
        }

        [$payloadEncoded, $signatureEncoded] = $parts;
        $expectedSignature = self::base64UrlEncode(
            hash_hmac('sha256', $payloadEncoded, $this->signingSecret, true)
        );

        if (!hash_equals($expectedSignature, $signatureEncoded)) {
            throw DomainException::validation('Invalid or tampered cursor');
        }

        $rawJson = self::base64UrlDecode($payloadEncoded);
        if ($rawJson === null) {
            throw DomainException::validation('Invalid or tampered cursor');
        }

        try {
            $decoded = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw DomainException::validation('Invalid or tampered cursor');
        }

        if (!is_array($decoded)) {
            throw DomainException::validation('Invalid or tampered cursor');
        }

        /** @var array<string, mixed> $result */
        $result = $decoded;

        return $result;
    }

    /**
     * @template TItem
     * @param list<TItem> $items
     * @return array{
     *     items: list<TItem>,
     *     next_cursor: ?string,
     *     has_more: bool,
     *     total_matched: int,
     *     arrow_flight_descriptor: array{
     *         protocol: string,
     *         batch_rows: int,
     *         schema_version: string,
     *         offset: int,
     *         tenant_id: string
     *     }
     * }
     */
    public function paginate(
        array $items,
        int $limit,
        ?string $afterCursor = null,
        string $tenantId = ''
    ): array {
        if ($limit < 1) {
            throw DomainException::validation('Pagination limit must be >= 1.', [
                'limit' => $limit,
            ]);
        }

        $offset = 0;
        if ($afterCursor !== null && $afterCursor !== '') {
            $cursorData = $this->decode($afterCursor);

            if (
                $tenantId !== ''
                && isset($cursorData['tenant_id'])
                && is_string($cursorData['tenant_id'])
                && $cursorData['tenant_id'] !== ''
                && !hash_equals($tenantId, $cursorData['tenant_id'])
            ) {
                throw DomainException::forbidden('Cursor tenant mismatch.', [
                    'expected_tenant_id' => $tenantId,
                ]);
            }

            if (!isset($cursorData['offset']) || !is_int($cursorData['offset']) || $cursorData['offset'] < 0) {
                throw DomainException::validation('Invalid or tampered cursor');
            }

            $offset = $cursorData['offset'];
        }

        $totalMatched = count($items);
        $pageItems = array_slice($items, $offset, $limit);
        $nextOffset = $offset + count($pageItems);
        $hasMore = $nextOffset < $totalMatched;

        $nextCursor = $hasMore
            ? $this->encode([
                'offset' => $nextOffset,
                'limit' => $limit,
                'tenant_id' => $tenantId,
                'schema_version' => 'v2',
            ])
            : null;

        return [
            'items' => $pageItems,
            'next_cursor' => $nextCursor,
            'has_more' => $hasMore,
            'total_matched' => $totalMatched,
            'arrow_flight_descriptor' => [
                'protocol' => 'arrow-flight-v1',
                'batch_rows' => count($pageItems),
                'schema_version' => 'v2',
                'offset' => $offset,
                'tenant_id' => $tenantId,
            ],
        ];
    }

    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): ?string
    {
        $remainder = strlen($data) % 4;
        if ($remainder > 0) {
            $data .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode(strtr($data, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
