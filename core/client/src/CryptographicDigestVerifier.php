<?php

declare(strict_types=1);

namespace Core\Client;

use SodiumException;

final class CryptographicDigestVerifier
{
    /**
     * @param array<int|string, mixed> $payload
     */
    public function canonicalize(array $payload): string
    {
        $sorted = $this->sortRecursive($payload);

        return json_encode(
            $sorted,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }

    /**
     * @param array<int|string, mixed> $payload
     */
    public function computeDigest(array $payload): string
    {
        return hash('sha256', $this->canonicalize($payload));
    }

    /**
     * @param array<int|string, mixed> $payload
     */
    public function verifyDigest(array $payload, string $expectedDigestHex): bool
    {
        if (preg_match('/^[a-fA-F0-9]{64}$/', $expectedDigestHex) !== 1) {
            return false;
        }

        return hash_equals($this->computeDigest($payload), strtolower($expectedDigestHex));
    }

    /**
     * @return array{public_key: string, secret_key: string}
     */
    public function generateKeyPair(): array
    {
        $keyPair = sodium_crypto_sign_keypair();
        $publicKey = sodium_crypto_sign_publickey($keyPair);
        $secretKey = sodium_crypto_sign_secretkey($keyPair);

        return [
            'public_key' => sodium_bin2hex($publicKey),
            'secret_key' => sodium_bin2hex($secretKey),
        ];
    }

    /**
     * @param array<int|string, mixed> $payload
     */
    public function signPayload(array $payload, string $secretKeyHex): string
    {
        $expectedLength = SODIUM_CRYPTO_SIGN_SECRETKEYBYTES * 2;
        if (
            strlen($secretKeyHex) !== $expectedLength
            || preg_match('/^[a-fA-F0-9]+$/', $secretKeyHex) !== 1
        ) {
            throw new DomainException(
                'INVALID_SIGNING_KEY',
                'Ed25519 secret key must be a valid 64-byte hex-encoded string.',
                422
            );
        }

        try {
            $secretKey = sodium_hex2bin($secretKeyHex);
            $message = $this->canonicalize($payload);
            $signature = sodium_crypto_sign_detached($message, $secretKey);

            return sodium_bin2hex($signature);
        } catch (SodiumException $exception) {
            throw new DomainException(
                'SIGNING_FAILED',
                'Failed to sign payload with Ed25519 key.',
                500,
                [],
                false,
                $exception
            );
        }
    }

    /**
     * @param array<int|string, mixed> $payload
     */
    public function verifySignature(
        array $payload,
        string $signatureHex,
        string $publicKeyHex
    ): bool {
        $expectedSigLength = SODIUM_CRYPTO_SIGN_BYTES * 2;
        $expectedPubLength = SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES * 2;

        if (
            strlen($signatureHex) !== $expectedSigLength
            || strlen($publicKeyHex) !== $expectedPubLength
            || preg_match('/^[a-fA-F0-9]+$/', $signatureHex) !== 1
            || preg_match('/^[a-fA-F0-9]+$/', $publicKeyHex) !== 1
        ) {
            return false;
        }

        try {
            $signature = sodium_hex2bin($signatureHex);
            $publicKey = sodium_hex2bin($publicKeyHex);
            $message = $this->canonicalize($payload);

            return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        } catch (SodiumException) {
            return false;
        }
    }

    /**
     * @param array<int|string, mixed> $payload
     * @return array{digest: string, digest_verified: bool, signature_verified: bool}
     */
    public function verifyPayloadIntegrity(
        array $payload,
        ?string $digestSha256,
        ?string $signatureHex,
        ?string $publicKeyHex,
        bool $requireEd25519 = false
    ): array {
        $computedDigest = $this->computeDigest($payload);
        $digestVerified = true;

        if ($digestSha256 !== null) {
            if (!$this->verifyDigest($payload, $digestSha256)) {
                throw new DomainException(
                    'DIGEST_MISMATCH',
                    'Payload SHA-256 digest does not match canonical payload.',
                    422
                );
            }
            $digestVerified = true;
        }

        $hasSignatureInput = $signatureHex !== null || $publicKeyHex !== null;
        $signatureVerified = false;

        if ($requireEd25519 || $hasSignatureInput) {
            if ($signatureHex === null || $publicKeyHex === null) {
                throw new DomainException(
                    'SIGNATURE_REQUIRED',
                    'Both Ed25519 signature and public key are required for verification.',
                    422
                );
            }

            if (!$this->verifySignature($payload, $signatureHex, $publicKeyHex)) {
                throw new DomainException(
                    'INVALID_SIGNATURE',
                    'Ed25519 detached signature verification failed.',
                    422
                );
            }

            $signatureVerified = true;
        }

        return [
            'digest' => $computedDigest,
            'digest_verified' => $digestVerified,
            'signature_verified' => $signatureVerified,
        ];
    }

    /**
     * @param array<int|string, mixed> $data
     * @return array<int|string, mixed>
     */
    private function sortRecursive(array $data): array
    {
        if (!array_is_list($data)) {
            ksort($data, SORT_STRING);
        }

        foreach ($data as $key => $value) {
            if (is_array($value)) {
                $data[$key] = $this->sortRecursive($value);
            }
        }

        return $data;
    }
}
