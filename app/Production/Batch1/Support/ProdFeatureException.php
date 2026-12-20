<?php

declare(strict_types=1);

namespace App\Production\Batch1\Support;

use RuntimeException;

final class ProdFeatureException extends RuntimeException
{
    /**
     * @param  array<string, mixed>  $details
     */
    public function __construct(
        public readonly int $statusCode,
        public readonly string $errorCode,
        string $message,
        public readonly bool $retryable = false,
        public readonly bool $degradedFallbackUsed = false,
        public readonly array $details = [],
    ) {
        parent::__construct($message);
    }

    /**
     * @return array{error: array<string, mixed>}
     */
    public function toResponsePayload(string $correlationId): array
    {
        return [
            'error' => [
                'code' => $this->errorCode,
                'message' => $this->getMessage(),
                'retryable' => $this->retryable,
                'degraded_fallback_used' => $this->degradedFallbackUsed,
                'correlation_id' => $correlationId,
                'details' => $this->details,
            ],
        ];
    }
}
