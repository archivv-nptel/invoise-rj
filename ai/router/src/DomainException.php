<?php

declare(strict_types=1);

namespace Ai\Router;

use RuntimeException;
use Throwable;

final class DomainException extends RuntimeException
{
    private string $errorCode;

    private int $httpStatus;

    /** @var array<string, mixed> */
    private array $details;

    /**
     * @param array<string, mixed> $details
     */
    public function __construct(
        string $message,
        string $errorCode = 'DOMAIN_ERROR',
        int $httpStatus = 422,
        array $details = [],
        ?Throwable $previous = null
    ) {
        parent::__construct($message, $httpStatus, $previous);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->details = $details;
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

    /**
     * @return array<string, mixed>
     */
    public function toErrorPayload(): array
    {
        return [
            'error' => [
                'code' => $this->errorCode,
                'message' => $this->getMessage(),
                'status' => $this->httpStatus,
                'details' => $this->details,
            ],
        ];
    }
}
