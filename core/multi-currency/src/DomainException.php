<?php

declare(strict_types=1);

namespace Core\MultiCurrency;

/**
 * Domain-level exception carrying canonical error metadata for R20-F02.
 */
final class DomainException extends \RuntimeException
{
    private string $errorCode;

    private int $httpStatus;

    /** @var array<string, mixed> */
    private array $details;

    private bool $retryable;

    /**
     * @param array<string, mixed> $details
     */
    public function __construct(
        string $message,
        string $errorCode,
        int $httpStatus = 422,
        array $details = [],
        bool $retryable = false,
        ?\Throwable $previous = null
    ) {
        parent::__construct($message, $httpStatus, $previous);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->details = $details;
        $this->retryable = $retryable;
    }

    public function getErrorCode(): string
    {
        return $this->errorCode;
    }

    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }

    /**
     * @return array<string, mixed>
     */
    public function getDetails(): array
    {
        return $this->details;
    }

    public function isRetryable(): bool
    {
        return $this->retryable;
    }

    /**
     * @return array{
     *     code: string,
     *     message: string,
     *     http_status: int,
     *     retryable: bool,
     *     details: array<string, mixed>,
     *     correlation_id: ?string
     * }
     */
    public function toErrorEnvelope(?string $correlationId = null): array
    {
        return [
            'code' => $this->errorCode,
            'message' => $this->getMessage(),
            'http_status' => $this->httpStatus,
            'retryable' => $this->retryable,
            'details' => $this->details,
            'correlation_id' => $correlationId,
        ];
    }
}
