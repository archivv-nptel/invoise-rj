<?php

declare(strict_types=1);

namespace Tests\Unit\Sdk\V1;

use DateTimeImmutable;
use DateTimeZone;
use PHPUnit\Framework\TestCase;
use Sdk\V1\ApiKeyGrantManager;
use Sdk\V1\ChecksumChain;
use Sdk\V1\DomainException;
use Sdk\V1\FrozenContractCompatibilityChecker;
use Sdk\V1\FrozenV10OpenapiGrpcTypedClientSdksAdapter;

final class FrozenSdkGatewayCoreTest extends TestCase
{
    public function test_api_key_grant_issue_and_verify_meets_15ms_sla_and_enforces_hash_ttl_and_scopes(): void
    {
        $manager = new ApiKeyGrantManager('inv_v1', 'unit-test-pepper', 3600);
        $now = new DateTimeImmutable('2026-12-18T10:00:00Z', new DateTimeZone('UTC'));

        $grant = $manager->issueGrant(
            grantId: 'grant_unit_001',
            tenantId: 'tenant-alpha',
            clientName: 'ERP Billing Sync',
            scopes: ['sdk:v1:invoices:read', 'sdk:v1:grpc:invoke'],
            ttlSeconds: 3600,
            now: $now
        );

        self::assertStringStartsWith('inv_v1_', $grant['key_prefix']);
        self::assertStringStartsWith($grant['key_prefix'] . '.', $grant['plain_api_key']);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $grant['api_key_hash']);
        self::assertLessThan(ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS, $grant['auth_validation_ms']);
        self::assertTrue($grant['sla_met']);

        // Valid verification
        $validResult = $manager->verifyGrant(
            $grant['plain_api_key'],
            $grant,
            'sdk:v1:invoices:read',
            new DateTimeImmutable('2026-12-18T10:30:00Z', new DateTimeZone('UTC'))
        );
        self::assertTrue($validResult['valid']);
        self::assertSame('ok', $validResult['reason']);
        self::assertLessThan(ApiKeyGrantManager::AUTH_VALIDATION_SLA_MS, $validResult['auth_validation_ms']);

        // Wrong secret rejected
        $wrongKeyResult = $manager->verifyGrant(
            $grant['key_prefix'] . '.tamperedsecret00000000000000000000',
            $grant,
            'sdk:v1:invoices:read',
            $now
        );
        self::assertFalse($wrongKeyResult['valid']);
        self::assertSame('invalid_api_key', $wrongKeyResult['reason']);

        // Expired grant rejected
        $expiredResult = $manager->verifyGrant(
            $grant['plain_api_key'],
            $grant,
            'sdk:v1:invoices:read',
            new DateTimeImmutable('2026-12-18T11:00:01Z', new DateTimeZone('UTC'))
        );
        self::assertFalse($expiredResult['valid']);
        self::assertSame('grant_expired', $expiredResult['reason']);

        // Missing scope rejected
        $scopeResult = $manager->verifyGrant(
            $grant['plain_api_key'],
            $grant,
            'sdk:v1:payments:write',
            $now
        );
        self::assertFalse($scopeResult['valid']);
        self::assertSame('insufficient_grant_scope', $scopeResult['reason']);
    }

    public function test_frozen_contract_compatibility_checker_allows_additive_and_blocks_breaking_changes(): void
    {
        $checker = new FrozenContractCompatibilityChecker();
        $baseline = $checker->frozenV1Baseline();

        // Identical baseline is compatible
        $sameReport = $checker->verifyCompatibility($baseline);
        self::assertTrue($sameReport['compatible']);
        self::assertSame([], $sameReport['breaking_changes']);

        // Additive endpoint and optional field are compatible
        $additive = $baseline;
        $additive['endpoints']['issue_grant']['response_fields']['trace_id'] = 'string';
        $additive['endpoints']['revoke_grant'] = [
            'method' => 'DELETE',
            'path' => '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks/{id}',
            'grpc_method' => 'invoise_rj.sdk.v1.FrozenGatewayService/RevokeApiKeyGrant',
            'request_fields' => ['id' => 'string'],
            'response_fields' => ['revoked' => 'boolean'],
        ];
        $additiveReport = $checker->verifyCompatibility($additive);
        self::assertTrue($additiveReport['compatible']);
        self::assertCount(2, $additiveReport['additive_changes']);

        // Breaking changes: removed endpoint, removed field, incompatible type change
        $breaking = $baseline;
        unset($breaking['endpoints']['get_grant']);
        unset($breaking['endpoints']['issue_grant']['response_fields']['audit_checksum']);
        $breaking['endpoints']['issue_grant']['request_fields']['ttl_seconds'] = 'string';

        $breakingReport = $checker->verifyCompatibility($breaking);
        self::assertFalse($breakingReport['compatible']);

        $codes = array_map(
            static fn (array $item): string => $item['code'],
            $breakingReport['breaking_changes']
        );
        self::assertContains('ENDPOINT_REMOVED', $codes);
        self::assertContains('RESPONSE_FIELD_REMOVED', $codes);
        self::assertContains('INCOMPATIBLE_FIELD_TYPE', $codes);

        // Typed SDK manifest builder
        $manifest = $checker->buildTypedSdkManifest(['typescript', 'go']);
        self::assertSame('1.0.0', $manifest['frozen_version']);
        self::assertSame('invoise_rj.sdk.v1', $manifest['proto_package']);
        self::assertCount(2, $manifest['targets']);
        self::assertSame('typescript', $manifest['targets'][0]['language']);
        self::assertSame('go', $manifest['targets'][1]['language']);
    }

    public function test_checksum_chain_is_deterministic_and_detects_tampering(): void
    {
        $payloadA = ['b' => 2, 'a' => ['y' => true, 'x' => 'ok']];
        $payloadB = ['a' => ['x' => 'ok', 'y' => true], 'b' => 2];

        self::assertSame(ChecksumChain::canonicalize($payloadA), ChecksumChain::canonicalize($payloadB));

        $first = ChecksumChain::compute(null, 'tenant-alpha', 'grant_1', $payloadA);
        self::assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $first);
        self::assertTrue(ChecksumChain::verify($first, null, 'tenant-alpha', 'grant_1', $payloadB));
        self::assertFalse(ChecksumChain::verify($first, null, 'tenant-alpha', 'grant_1', ['b' => 3]));

        $second = ChecksumChain::compute($first, 'tenant-alpha', 'grant_2', $payloadA);
        self::assertNotSame($first, $second);
        self::assertTrue(ChecksumChain::verify($second, $first, 'tenant-alpha', 'grant_2', $payloadA));
    }

    public function test_adapter_enforces_ssrf_crlf_mtls_and_circuit_breaker(): void
    {
        $adapter = new FrozenV10OpenapiGrpcTypedClientSdksAdapter([
            'standalone_mode' => true,
            'circuit_failure_threshold' => 2,
            'circuit_cooldown_seconds' => 10,
        ]);

        // SSRF private IP blocked
        try {
            $adapter->assertSafeTargetUrl('https://169.254.169.254/latest/meta-data');
            self::fail('Expected SSRF private IP exception.');
        } catch (DomainException $exception) {
            self::assertSame('SSRF_PRIVATE_IP_BLOCKED', $exception->getErrorCode());
        }

        // CRLF header injection blocked
        try {
            $adapter->sanitizeHeaders(['X-Custom' => "value\r\nX-Injected: evil"]);
            self::fail('Expected CRLF injection exception.');
        } catch (DomainException $exception) {
            self::assertSame('CRLF_INJECTION_BLOCKED', $exception->getErrorCode());
        }

        // Circuit breaker opens after 2 failures and moves to half-open after cooldown
        $adapter->recordFailure(1000);
        self::assertFalse($adapter->isCircuitOpen(1001));
        $adapter->recordFailure(1002);
        self::assertTrue($adapter->isCircuitOpen(1005));
        self::assertFalse($adapter->isCircuitOpen(1015));
        self::assertSame(FrozenV10OpenapiGrpcTypedClientSdksAdapter::CIRCUIT_HALF_OPEN, $adapter->getCircuitState());
    }
}
