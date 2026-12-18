<?php

declare(strict_types=1);

namespace Auth\Rebac;

use RuntimeException;

final class DomainException extends RuntimeException
{
    private string $errorCode;

    private int $httpStatus;

    /** @var array<string, mixed> */
    private array $context;

    /**
     * @param array<string, mixed> $context
     */
    public function __construct(
        string $message,
        string $errorCode,
        int $httpStatus,
        array $context = [],
    ) {
        parent::__construct($message, $httpStatus);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->context = $context;
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function validation(string $message, array $context = []): self
    {
        return new self($message, 'VALIDATION_ERROR', 422, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function forbidden(string $message, array $context = []): self
    {
        return new self($message, 'FORBIDDEN', 403, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function tenantIsolationViolation(string $message, array $context = []): self
    {
        return new self($message, 'TENANT_ISOLATION_VIOLATION', 403, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function idempotencyConflict(string $message, array $context = []): self
    {
        return new self($message, 'IDEMPOTENCY_CONFLICT', 409, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function rateLimited(string $message, array $context = []): self
    {
        return new self($message, 'RATE_LIMITED', 429, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function notFound(string $message, array $context = []): self
    {
        return new self($message, 'NOT_FOUND', 404, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function upstreamUnavailable(string $message, array $context = []): self
    {
        return new self($message, 'UPSTREAM_UNAVAILABLE', 503, $context);
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function securityViolation(string $message, array $context = []): self
    {
        return new self($message, 'SECURITY_VIOLATION', 400, $context);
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
}
