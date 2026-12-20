<?php

declare(strict_types=1);

namespace App\Security;

final readonly class AuthResult
{
    private function __construct(
        public bool $authenticated,
        public int $statusCode,
        public ?string $errorCode,
        public ?string $message,
        public ?AuthenticatedPrincipal $principal,
    ) {
    }

    public static function allow(AuthenticatedPrincipal $principal): self
    {
        return new self(true, 200, null, null, $principal);
    }

    public static function deny(int $statusCode, string $errorCode, string $message): self
    {
        return new self(false, $statusCode, $errorCode, $message, null);
    }

    /**
     * @return array{error: array{code: string, message: string, retryable: bool}}
     */
    public function toErrorPayload(): array
    {
        return [
            'error' => [
                'code' => $this->errorCode ?? 'UNAUTHENTICATED',
                'message' => $this->message ?? 'Authentication required.',
                'retryable' => false,
            ],
        ];
    }
}
