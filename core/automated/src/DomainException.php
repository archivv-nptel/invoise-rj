<?php

declare(strict_types=1);

namespace Core\Automated;

final class DomainException extends \RuntimeException
{
    private string $errorCode;
    private int $httpStatus;
    private bool $retryable;
    private bool $degradedFallbackUsed;

    /** @var array<string, mixed> */
    private array $context;

    /**
     * @param array<string, mixed> $context
     */
    public function __construct(
        string $message,
        string $errorCode,
        int $httpStatus = 500,
        bool $retryable = false,
        array $context = [],
        bool $degradedFallbackUsed = false,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $httpStatus, $previous);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->retryable = $retryable;
        $this->context = $context;
        $this->degradedFallbackUsed = $degradedFallbackUsed;
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function validation(string $message, array $context = []): self
    {
        return new self(
            $message,
            'R20_F07_VALIDATION_ERROR',
            422,
            false,
            $context,
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function forbidden(string $message, array $context = []): self
    {
        return new self(
            $message,
            'R20_F07_FORBIDDEN',
            403,
            false,
            $context,
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function notFound(string $message, array $context = []): self
    {
        return new self(
            $message,
            'R20_F07_NOT_FOUND',
            404,
            false,
            $context,
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function conflict(string $message, array $context = []): self
    {
        return new self(
            $message,
            'R20_F07_CONFLICT',
            409,
            false,
            $context,
        );
    }

    /**
     * @param array<string, mixed> $context
     */
    public static function providerUnavailable(
        string $message,
        array $context = [],
        bool $degradedFallbackUsed = false,
    ): self {
        return new self(
            $message,
            'OWN20_PROVIDER_UNAVAILABLE',
            503,
            true,
            $context,
            $degradedFallbackUsed,
        );
    }

    public function errorCode(): string
    {
        return $this->errorCode;
    }

    public function httpStatus(): int
    {
        return $this->httpStatus;
    }

    public function isRetryable(): bool
    {
        return $this->retryable;
    }

    public function degradedFallbackUsed(): bool
    {
        return $this->degradedFallbackUsed;
    }

    /**
     * @return array<string, mixed>
     */
    public function context(): array
    {
        return $this->context;
    }

    /**
     * @return array{
     *     code: string,
     *     error_code: string,
     *     message: string,
     *     retryable: bool,
     *     degraded_fallback_used: bool,
     *     context: array<string, mixed>
     * }
     */
    public function toArray(): array
    {
        return [
            'code' => $this->errorCode,
            'error_code' => $this->errorCode,
            'message' => $this->getMessage(),
            'retryable' => $this->retryable,
            'degraded_fallback_used' => $this->degradedFallbackUsed,
            'context' => $this->context,
        ];
    }
}
