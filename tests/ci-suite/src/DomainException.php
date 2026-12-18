<?php

declare(strict_types=1);

namespace CiSuite\Quality;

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
        string $errorCode = 'R20_F15_DOMAIN_ERROR',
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
    public static function validation(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_VALIDATION_ERROR', 422, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function unauthorized(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_UNAUTHORIZED', 401, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function forbidden(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_FORBIDDEN', 403, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function notFound(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_NOT_FOUND', 404, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function conflict(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_IDEMPOTENCY_CONFLICT', 409, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function upstreamUnavailable(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_UPSTREAM_UNAVAILABLE', 503, $details);
    }

    /**
     * @param array<string, mixed> $details
     */
    public static function ssrfBlocked(string $message, array $details = []): self
    {
        return new self($message, 'R20_F15_SSRF_BLOCKED', 400, $details);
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
