<?php

declare(strict_types=1);

namespace Core\Accounting;

use RuntimeException;
use Throwable;

final class DomainException extends RuntimeException
{
    private readonly string $errorCode;

    private readonly int $httpStatus;

    /** @var array<string, mixed> */
    private readonly array $context;

    /**
     * @param array<string, mixed> $context
     */
    public function __construct(
        string $errorCode,
        string $message,
        int $httpStatus = 400,
        array $context = [],
        ?Throwable $previous = null
    ) {
        parent::__construct($message, $httpStatus, $previous);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->context = $context;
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
    public function context(): array
    {
        return $this->context;
    }

    /**
     * @return array<string, mixed>
     */
    public function toProblemArray(): array
    {
        return [
            'error' => $this->errorCode,
            'message' => $this->getMessage(),
            'status' => $this->httpStatus,
            'context' => $this->context,
        ];
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function badRequest(string $errorCode, string $message, array $context = []): self
    {
        return new self($errorCode, $message, 400, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function forbidden(string $errorCode, string $message, array $context = []): self
    {
        return new self($errorCode, $message, 403, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function notFound(string $errorCode, string $message, array $context = []): self
    {
        return new self($errorCode, $message, 404, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function conflict(string $errorCode, string $message, array $context = []): self
    {
        return new self($errorCode, $message, 409, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function unprocessable(string $errorCode, string $message, array $context = []): self
    {
        return new self($errorCode, $message, 422, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function serviceUnavailable(string $errorCode, string $message, array $context = []): self
    {
        return new self($errorCode, $message, 503, $context);
    }
}
