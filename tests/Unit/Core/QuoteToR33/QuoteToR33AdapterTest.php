<?php

declare(strict_types=1);

namespace Tests\Unit\Core\QuoteToR33;

use Core\QuoteToR33\CircuitBreaker;
use Core\QuoteToR33\DomainException;
use Core\QuoteToR33\QuoteToR33SignatureToInvoiceAdapter;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class QuoteToR33AdapterTest extends TestCase
{
    /**
     * @return array<string, array{0: string}>
     */
    public static function ssrfBlockedUrlsProvider(): array
    {
        return [
            'ipv4 loopback' => ['http://127.0.0.1'],
            'aws metadata ip' => ['http://169.254.169.254'],
            'rfc1918 private 10/8' => ['https://10.0.0.1'],
            'ipv6 loopback' => ['https://[::1]'],
            'file scheme' => ['file:///etc/passwd'],
        ];
    }

    #[DataProvider('ssrfBlockedUrlsProvider')]
    public function testSsrfGuardBlocksPrivateLoopbackMetadataAndFileUrls(string $blockedUrl): void
    {
        $adapter = new QuoteToR33SignatureToInvoiceAdapter(
            ['sidecar_endpoint' => 'https://r33.meridian.example.com'],
            new CircuitBreaker()
        );

        $this->expectException(DomainException::class);
        $adapter->validateEndpointUrl($blockedUrl);
    }

    public function testSanitizeCorrelationIdBlocksCrlfHeaderInjection(): void
    {
        $adapter = new QuoteToR33SignatureToInvoiceAdapter(
            ['sidecar_endpoint' => 'https://r33.meridian.example.com'],
            new CircuitBreaker()
        );

        $this->expectException(DomainException::class);
        $adapter->sanitizeCorrelationId("corr-2026-abc\r\nX-Injected-Header: malicious");
    }

    public function testValidateMtlsConfigRejectsMissingCertificateAndKeyPaths(): void
    {
        $missingBase = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r20_f06_nonexistent_' . bin2hex(random_bytes(4));

        $adapter = new QuoteToR33SignatureToInvoiceAdapter(
            [
                'sidecar_endpoint' => 'https://r33.meridian.example.com',
                'mtls_enabled' => true,
                'mtls_cert_path' => $missingBase . '.crt',
                'mtls_key_path' => $missingBase . '.key',
            ],
            new CircuitBreaker()
        );

        $this->expectException(DomainException::class);
        $adapter->probeHealth();
    }

    public function testCircuitBreakerTripsOnRepeatedTransportFailuresAndThrowsProviderUnavailable(): void
    {
        $breaker = new CircuitBreaker(5, 60);

        $failingTransport = static function (string $url, array $payload, array $headers): array {
            throw new RuntimeException('Simulated sidecar transport timeout');
        };

        $adapter = new QuoteToR33SignatureToInvoiceAdapter(
            [
                'sidecar_endpoint' => 'https://r33.meridian.example.com',
                'standalone_mode' => false,
            ],
            $breaker,
            $failingTransport
        );

        for ($attempt = 1; $attempt <= 5; $attempt++) {
            try {
                $adapter->verifyR33Signature('tenant-acme-01', 'Q-1001', 'ENV-1', 'corr-trip-' . $attempt);
                self::fail('Expected DomainException on transport failure attempt ' . $attempt);
            } catch (DomainException $e) {
                self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $e->errorCode());
            }
        }

        self::assertSame('open', $breaker->state());

        try {
            $adapter->verifyR33Signature('tenant-acme-01', 'Q-1002', 'ENV-2', 'corr-trip-open');
            self::fail('Expected DomainException when circuit breaker is open');
        } catch (DomainException $e) {
            self::assertSame('OWN20_PROVIDER_UNAVAILABLE', $e->errorCode());
        }
    }
}
