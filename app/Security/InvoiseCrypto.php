<?php

declare(strict_types=1);

namespace App\Security;

use InvalidArgumentException;
use RuntimeException;

/**
 * Standard cryptographic primitives for Invoise RJ.
 * Uses SHA-256, HMAC-SHA256, AES-256-GCM, and constant-time comparisons only.
 */
final class InvoiseCrypto
{
    public static function sha256Hex(string $input): string
    {
        return hash('sha256', $input);
    }

    public static function hmacSha256(string $payload, string $secret): string
    {
        if (strlen($secret) < 16) {
            throw new InvalidArgumentException('Signing secret must be at least 16 bytes.');
        }

        return hash_hmac('sha256', $payload, $secret);
    }

    public static function verifyHmac(string $payload, string $signatureHex, string $secret): bool
    {
        if ($signatureHex === '' || strlen($secret) < 16) {
            return false;
        }

        $expected = hash_hmac('sha256', $payload, $secret);

        return hash_equals($expected, strtolower($signatureHex));
    }

    /**
     * Deterministic SHA-256 checksum over canonicalized associative payloads.
     *
     * @param  array<string, mixed>  $payload
     */
    public static function canonicalPayloadChecksum(array $payload, string $secret = ''): string
    {
        $canonical = self::canonicalize($payload);
        $encoded = json_encode($canonical, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($encoded === false) {
            throw new RuntimeException('Unable to canonicalize payload for checksum.');
        }

        if ($secret !== '' && strlen($secret) >= 16) {
            return hash_hmac('sha256', $encoded, $secret);
        }

        return hash('sha256', $encoded);
    }

    /**
     * Encrypts plaintext using AES-256-GCM with a random 96-bit IV and authentication tag.
     */
    public static function encryptAes256Gcm(string $plaintext, string $keyMaterial, string $aad = ''): string
    {
        if (strlen($keyMaterial) < 16) {
            throw new InvalidArgumentException('Encryption key material must be at least 16 bytes.');
        }

        $key = hash('sha256', $keyMaterial, true);
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);

        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new RuntimeException('AES-256-GCM encryption failed.');
        }

        return base64_encode($iv . $tag . $ciphertext);
    }

    /**
     * Decrypts an AES-256-GCM envelope and verifies the authentication tag.
     */
    public static function decryptAes256Gcm(string $envelopeBase64, string $keyMaterial, string $aad = ''): string
    {
        if (strlen($keyMaterial) < 16) {
            throw new InvalidArgumentException('Encryption key material must be at least 16 bytes.');
        }

        $raw = base64_decode($envelopeBase64, true);
        if ($raw === false || strlen($raw) < 28) {
            throw new RuntimeException('Invalid AES-256-GCM envelope.');
        }

        $key = hash('sha256', $keyMaterial, true);
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ciphertext = substr($raw, 28);

        $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if ($plaintext === false) {
            throw new RuntimeException('AES-256-GCM decryption or authentication tag verification failed.');
        }

        return $plaintext;
    }

    public static function pseudonymize(string $identifier, string $secret): string
    {
        return substr(self::hmacSha256($identifier, $secret), 0, 32);
    }

    /**
     * @param  mixed  $value
     * @return mixed
     */
    private static function canonicalize(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }

        if (! array_is_list($value)) {
            ksort($value);
        }

        foreach ($value as $k => $v) {
            $value[$k] = self::canonicalize($v);
        }

        return $value;
    }
}
