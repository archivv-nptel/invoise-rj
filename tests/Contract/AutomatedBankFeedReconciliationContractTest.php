<?php

declare(strict_types=1);

namespace Tests\Contract;

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

final class AutomatedBankFeedReconciliationContractTest extends TestCase
{
    private const API_BASE = '/api/v2/invoise_rj/automated-bank-feed-reconciliation';
    private const EVENT_TYPE = 'com.meridian.r20.automated_bank_feed_reconciliation.v1';

    private function locateContractFile(array $extensions, array $nameKeywords): string
    {
        $rootDir = dirname(__DIR__, 2);
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($rootDir, RecursiveDirectoryIterator::SKIP_DOTS),
        );

        $candidates = [];
        /** @var SplFileInfo $file */
        foreach ($iterator as $file) {
            if (!$file->isFile()) {
                continue;
            }

            $path = $file->getPathname();
            if (
                str_contains($path, DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR)
                || str_contains($path, DIRECTORY_SEPARATOR . 'node_modules' . DIRECTORY_SEPARATOR)
                || str_contains($path, DIRECTORY_SEPARATOR . '.git' . DIRECTORY_SEPARATOR)
                || str_contains($path, DIRECTORY_SEPARATOR . 'tests' . DIRECTORY_SEPARATOR)
            ) {
                continue;
            }

            $ext = strtolower($file->getExtension());
            if (!in_array($ext, $extensions, true)) {
                continue;
            }

            $lowerPath = strtolower($path);
            foreach ($nameKeywords as $keyword) {
                if (str_contains($lowerPath, $keyword)) {
                    $candidates[] = $path;
                    break;
                }
            }
        }

        sort($candidates);
        self::assertNotEmpty(
            $candidates,
            sprintf(
                'Expected contract artifact matching extensions [%s] and keywords [%s].',
                implode(', ', $extensions),
                implode(', ', $nameKeywords),
            ),
        );

        return $candidates[0];
    }

    public function testOpenApiYamlDefinesAllAutomatedBankFeedReconciliationPaths(): void
    {
        $openApiPath = $this->locateContractFile(
            ['yaml', 'yml'],
            ['automated-bank-feed-reconciliation', 'automated_bank_feed_reconciliation', 'r20-f07', 'r20_f07'],
        );

        $content = file_get_contents($openApiPath);
        self::assertIsString($content);
        self::assertStringContainsString('openapi:', $content);

        self::assertStringContainsString(self::API_BASE, $content);
        $expectedPaths = [
            '/healthz:',
            '/execute:',
            '/schedule:',
            '/dispatch:',
            '/{id}:',
            '/{id}/stream:',
            '/{id}/transition:',
        ];

        foreach ($expectedPaths as $expectedPath) {
            self::assertStringContainsString(
                $expectedPath,
                $content,
                "OpenAPI YAML is missing required path: {$expectedPath}",
            );
        }
    }

    public function testCloudEventsJsonSchemaDefinesEventTypeAndEnvelope(): void
    {
        $schemaPath = $this->locateContractFile(
            ['json'],
            ['automated-bank-feed-reconciliation', 'automated_bank_feed_reconciliation', 'r20-f07', 'r20_f07', 'cloudevent'],
        );

        $raw = file_get_contents($schemaPath);
        self::assertIsString($raw);

        $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        self::assertStringContainsString(self::EVENT_TYPE, $raw);

        $properties = $decoded['properties'] ?? [];
        self::assertIsArray($properties);
        self::assertArrayHasKey('specversion', $properties);
        self::assertArrayHasKey('type', $properties);
        self::assertArrayHasKey('source', $properties);
        self::assertArrayHasKey('id', $properties);
    }

    public function testGraphQlSdlDefinesReconciliationSchema(): void
    {
        $sdlPath = $this->locateContractFile(
            ['graphql', 'gql'],
            ['automated-bank-feed-reconciliation', 'automated_bank_feed_reconciliation', 'r20-f07', 'r20_f07'],
        );

        $sdl = file_get_contents($sdlPath);
        self::assertIsString($sdl);
        self::assertMatchesRegularExpression('/\btype\s+\w*Reconciliation\w*/i', $sdl);
        self::assertMatchesRegularExpression('/\b(Query|Mutation)\b/', $sdl);
    }

    public function testTypeScriptSdkExposesApiBaseAndOperations(): void
    {
        $sdkPath = $this->locateContractFile(
            ['ts'],
            ['automated-bank-feed-reconciliation', 'automated_bank_feed_reconciliation', 'r20-f07', 'r20_f07'],
        );

        $sdk = file_get_contents($sdkPath);
        self::assertIsString($sdk);
        self::assertStringContainsString(self::API_BASE, $sdk);
        self::assertStringContainsString('X-Tenant-Id', $sdk);
        self::assertStringContainsString('Idempotency-Key', $sdk);
        self::assertMatchesRegularExpression('/\b(execute|dispatch|schedule|transition)\b/i', $sdk);
    }
}
