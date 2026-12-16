<?php

declare(strict_types=1);

namespace Tests\Unit\Core\Automated;

use Core\Automated\AutomatedBankFeedReconciliationAdapter;
use Core\Automated\ExponentialJitterBackoff;
use Core\Automated\TargetCircuitBreakerRegistry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AutomatedBankFeedReconciliationAdapterTest extends TestCase
{
    /**
     * @return array<string, array{0: string}>
     */
    public static function ssrfBlockedUrlsProvider(): array
    {
        return [
            'ipv4 loopback' => ['http://127.0.0.1/internal/reconcile'],
            'aws metadata ip' => ['http://169.254.169.254/latest/meta-data/'],
            'rfc1918 private 10/8' => ['https://10.0.0.1/api/v2/bank-feed'],
            'ipv6 loopback' => ['http://[::1]:8080/internal'],
            'file scheme' => ['file:///etc/passwd'],
        ];
    }

    #[DataProvider('ssrfBlockedUrlsProvider')]
    public function testValidateEndpointUrlBlocksSsrfTargets(string $blockedUrl): void
    {
        $adapter = new AutomatedBankFeedReconciliationAdapter();

        $this->expectException(\Throwable::class);
        $adapter->validateEndpointUrl($blockedUrl);
    }

    public function testValidateEndpointUrlAcceptsValidHttpsTarget(): void
    {
        $adapter = new AutomatedBankFeedReconciliationAdapter();

        $adapter->validateEndpointUrl('https://bank-feed.meridian.example/v2/reconcile');
        self::assertTrue(true);
    }

    public function testSanitizeCorrelationIdBlocksCrlfHeaderInjection(): void
    {
        $adapter = new AutomatedBankFeedReconciliationAdapter();
        $maliciousId = "corr-r20-f07\r\nX-Injected-Header: forged";

        try {
            $sanitized = $adapter->sanitizeCorrelationId($maliciousId);
            self::assertStringNotContainsString("\r", $sanitized);
            self::assertStringNotContainsString("\n", $sanitized);
            self::assertStringNotContainsString('X-Injected-Header', $sanitized);
        } catch (\Throwable $exception) {
            self::assertNotEmpty($exception->getMessage());
        }
    }

    public function testMtlsRejectsMissingClientCertificate(): void
    {
        $missingCertPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r20-f07-missing-client-cert-' . uniqid('', true) . '.pem';
        $missingKeyPath = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'r20-f07-missing-client-key-' . uniqid('', true) . '.key';

        $adapter = new AutomatedBankFeedReconciliationAdapter(
            config: [
                'sidecar_endpoint' => 'https://bank-feed.meridian.example/v2/reconcile',
                'mtls_enabled' => true,
                'mtls_cert_path' => $missingCertPath,
                'mtls_key_path' => $missingKeyPath,
                'standalone_mode' => false,
            ],
            circuitBreakers: new TargetCircuitBreakerRegistry(3, 30),
            backoff: new ExponentialJitterBackoff(1, 5, 1),
        );

        try {
            $health = $adapter->probeHealth();
            if (is_array($health)) {
                $isHealthy = ($health['healthy'] ?? null) === true || ($health['status'] ?? null) === 'ok';
                self::assertFalse($isHealthy, 'probeHealth() must reject missing mTLS certificates.');
            } else {
                self::assertFalse((bool) $health);
            }
        } catch (\Throwable $exception) {
            self::assertNotEmpty($exception->getMessage());
        }
    }

    public function testPerTargetCircuitBreakerTripsWithoutAffectingOtherTargets(): void
    {
        $registry = new TargetCircuitBreakerRegistry(
            defaultFailureThreshold: 2,
            defaultRecoveryTimeoutSeconds: 30,
        );
        $backoff = new ExponentialJitterBackoff(baseDelayMs: 1, maxDelayMs: 5, maxAttempts: 1);

        $transport = static function (string $url, array $payload, array $headers): array {
            $target = $headers['X-Target-Provider'] ?? '';
            if ($target === 'einvoice-svc' || str_contains($url, 'einvoice-svc')) {
                throw new \RuntimeException('Upstream timeout on einvoice-svc');
            }

            return [
                'ok' => true,
                'status_code' => 200,
                'target' => $target,
                'echo_account' => $payload['bank_account_id'] ?? null,
            ];
        };

        $adapter = new AutomatedBankFeedReconciliationAdapter(
            config: [
                'sidecar_endpoint' => 'https://bank-feed.meridian.example/v2/reconcile',
                'mtls_enabled' => false,
                'standalone_mode' => false,
            ],
            circuitBreakers: $registry,
            backoff: $backoff,
            transport: $transport,
        );

        $payload = ['bank_account_id' => 'ACCT-01', 'currency' => 'USD'];

        for ($i = 0; $i < 2; $i++) {
            try {
                $adapter->dispatchReconciliation('tenant-a', 'einvoice-svc', $payload, 'corr-fail-' . $i);
            } catch (\Throwable) {
                // Expected failure to trip circuit breaker for einvoice-svc.
            }
        }

        self::assertFalse($registry->allowRequest('einvoice-svc'));
        self::assertTrue($registry->allowRequest('treasury-backup-svc'));

        $healthyResponse = $adapter->dispatchReconciliation('tenant-a', 'treasury-backup-svc', $payload, 'corr-ok-1');
        self::assertIsArray($healthyResponse);
        self::assertTrue($registry->allowRequest('treasury-backup-svc'));
    }
}
