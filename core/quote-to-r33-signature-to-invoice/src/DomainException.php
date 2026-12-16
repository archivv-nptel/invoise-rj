<?php

declare(strict_types=1);

namespace Core\QuoteToR33;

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
        string $errorCode,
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
    public static function validation(string $msg, array $details = []): self
    {
        return new self($msg, 'R20_F06_VALIDATION_ERROR', 422, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function forbidden(string $msg, array $details = []): self
    {
        return new self($msg, 'R20_F06_TENANT_FORBIDDEN', 403, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function notFound(string $msg, array $details = []): self
    {
        return new self($msg, 'R20_F06_NOT_FOUND', 404, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function conflict(string $msg, array $details = []): self
    {
        return new self($msg, 'R20_F06_STATE_CONFLICT', 409, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function providerUnavailable(string $msg, array $details = []): self
    {
        return new self($msg, 'OWN20_PROVIDER_UNAVAILABLE', 503, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function memoryLimitExceeded(string $msg, array $details = []): self
    {
        return new self($msg, 'R20_F06_MEMORY_CEILING_EXCEEDED', 507, $details);
    }

    public function errorCode(): string
    {
        return $this->errorCode;
    }

    public function httpStatus(): int
    {
        return $this->httpStatus;
    }

    /**
     * @return array<string, mixed>
     */
    public function details(): array
    {
        return $this->details;
    }

    /**
     * @return array{error_code: string, message: string, http_status: int, details: array<string, mixed>}
     */
    public function toArray(): array
    {
        return [
            'error_code' => $this->errorCode,
            'message' => $this->getMessage(),
            'http_status' => $this->httpStatus,
            'details' => $this->details,
        ];
    }
}
