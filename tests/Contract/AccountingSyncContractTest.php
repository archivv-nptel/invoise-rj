<?php

declare(strict_types=1);

namespace Tests\Contract;

use Core\Accounting\AccountingSyncXeroQuickbooksTallySchema;
use PHPUnit\Framework\TestCase;

final class AccountingSyncContractTest extends TestCase
{
    public function testOpenApiYamlDefinesAllRoutesAndBasePath(): void
    {
        $path = dirname(__DIR__, 2) . '/openapi/r20-f08-accounting-sync-xero-quickbooks-tally.yaml';
        $this->assertFileExists($path);

        $content = (string) file_get_contents($path);
        $this->assertStringContainsString('openapi: 3.1.0', $content);
        $this->assertStringContainsString('/api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally', $content);
        $this->assertStringContainsString('/healthz:', $content);
        $this->assertStringContainsString('/execute:', $content);
        $this->assertStringContainsString('/{id}:', $content);
        $this->assertStringContainsString('/{id}/stream:', $content);
        $this->assertStringContainsString('/{id}/transition:', $content);
        $this->assertStringContainsString('X-Tenant-Id', $content);
        $this->assertStringContainsString('X-Tenant-Scopes', $content);
        $this->assertStringContainsString('Idempotency-Key', $content);
    }

    public function testCloudEventSchemaMatchesSchemaBuilderOutput(): void
    {
        $path = dirname(__DIR__, 2) . '/openapi/events/com.meridian.r20.accounting_sync_xero_quickbooks_tally.v1.json';
        $this->assertFileExists($path);

        $raw = (string) file_get_contents($path);
        $decoded = json_decode($raw, true);
        $this->assertIsArray($decoded);
        $this->assertSame('1.0', $decoded['properties']['specversion']['const']);
        $this->assertSame('/invoise-rj/r20-f08', $decoded['properties']['source']['const']);
        $this->assertSame(
            'com.meridian.r20.accounting_sync_xero_quickbooks_tally.v1',
            $decoded['properties']['type']['const']
        );

        $event = AccountingSyncXeroQuickbooksTallySchema::buildCloudEvent(
            'evt_contract_001',
            'r20f08_subject_001',
            'tenant-contract',
            [
                'state_id' => 'r20f08_subject_001',
                'status' => AccountingSyncXeroQuickbooksTallySchema::STATE_SYNCED,
                'provider' => 'xero',
                'lens_version' => 'xero.v2',
                'audit_checksum' => str_repeat('a', 64),
            ]
        );

        /** @var list<string> $required */
        $required = $decoded['required'];
        foreach ($required as $field) {
            $this->assertArrayHasKey($field, $event);
        }

        $this->assertSame($decoded['properties']['type']['const'], $event['type']);
        $this->assertSame($decoded['properties']['source']['const'], $event['source']);
        $this->assertSame($decoded['properties']['specversion']['const'], $event['specversion']);
    }

    public function testRoutesFileRegistersExactApiPrefixAndEndpoints(): void
    {
        $routesPath = dirname(__DIR__, 2) . '/routes/r20_f08.php';
        $this->assertFileExists($routesPath);

        $content = (string) file_get_contents($routesPath);
        $this->assertStringContainsString('api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally', $content);
        $this->assertStringContainsString('/healthz', $content);
        $this->assertStringContainsString('/execute', $content);
        $this->assertStringContainsString('/{id}', $content);
        $this->assertStringContainsString('/{id}/stream', $content);
        $this->assertStringContainsString('/{id}/transition', $content);
    }

    public function testProto3SidecarContractAndTypedTypeScriptSdkExist(): void
    {
        $root = dirname(__DIR__, 2);

        $protoPath = $root . '/openapi/proto/r20_f08_accounting_sync.proto';
        $this->assertFileExists($protoPath);
        $proto = (string) file_get_contents($protoPath);
        $this->assertStringContainsString('syntax = "proto3";', $proto);
        $this->assertStringContainsString('package invoise_rj.core.accounting.v1;', $proto);
        $this->assertStringContainsString('service AccountingSyncSidecarService', $proto);
        $this->assertStringContainsString('rpc ExecuteSync', $proto);

        $tsPath = $root . '/core/accounting/client/accounting_sync_xero_quickbooks_tally_client.ts';
        $this->assertFileExists($tsPath);
        $ts = (string) file_get_contents($tsPath);
        $this->assertStringContainsString('class AccountingSyncXeroQuickbooksTallyClient', $ts);
        $this->assertStringContainsString('/api/v2/invoise_rj/accounting-sync-xero-quickbooks-tally', $ts);
        $this->assertStringContainsString('Idempotency-Key', $ts);
    }
}
