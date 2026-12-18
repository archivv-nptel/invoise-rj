<?php

declare(strict_types=1);

namespace Api\Mcp;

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
     * @param array<string, mixed> $details
     */
    public static function validation(string $errorCode, string $message, array $details = []): self
    {
        return new self($errorCode, $message, 422, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function forbidden(string $errorCode, string $message, array $details = []): self
    {
        return new self($errorCode, $message, 403, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function conflict(string $errorCode, string $message, array $details = []): self
    {
        return new self($errorCode, $message, 409, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function notFound(string $errorCode, string $message, array $details = []): self
    {
        return new self($errorCode, $message, 404, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function badRequest(string $errorCode, string $message, array $details = []): self
    {
        return new self($errorCode, $message, 400, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function unavailable(string $errorCode, string $message, array $details = []): self
    {
        return new self($errorCode, $message, 503, $details);
    }
}
