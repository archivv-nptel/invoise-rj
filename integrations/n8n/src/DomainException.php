<?php

declare(strict_types=1);

namespace Integrations\N8n;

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
        string $errorCode,
        string $message,
        int $httpStatus = 400,
        array $details = [],
        ?Throwable $previous = null
    ) {
        parent::__construct($message, $httpStatus, $previous);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->details = $details;
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function validation(string $message, array $details = [], string $errorCode = 'VALIDATION_ERROR'): self
    {
        return new self($errorCode, $message, 422, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function unauthorized(string $message, array $details = [], string $errorCode = 'UNAUTHORIZED'): self
    {
        return new self($errorCode, $message, 401, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function forbidden(string $message, array $details = [], string $errorCode = 'FORBIDDEN'): self
    {
        return new self($errorCode, $message, 403, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function notFound(string $message, array $details = [], string $errorCode = 'NOT_FOUND'): self
    {
        return new self($errorCode, $message, 404, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function conflict(string $message, array $details = [], string $errorCode = 'IDEMPOTENCY_CONFLICT'): self
    {
        return new self($errorCode, $message, 409, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function security(string $message, array $details = [], string $errorCode = 'SECURITY_VIOLATION'): self
    {
        return new self($errorCode, $message, 403, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function degraded(string $message, array $details = [], string $errorCode = 'UPSTREAM_DEGRADED'): self
    {
        return new self($errorCode, $message, 503, $details);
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
    public function toArray(): array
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
