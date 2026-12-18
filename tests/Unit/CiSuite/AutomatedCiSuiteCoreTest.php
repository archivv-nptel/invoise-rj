<?php

declare(strict_types=1);

namespace Tests\Unit\CiSuite;

use CiSuite\Quality\AutomatedContractLoadRegressionCiSuiteAdapter;
use CiSuite\Quality\ChecksumChain;
use CiSuite\Quality\DomainException;
use CiSuite\Quality\IdorPropertyFuzzer;
use CiSuite\Quality\SchemaDriftDetector;
use CiSuite\Quality\TenantAuthorizer;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class AutomatedCiSuiteCoreTest extends TestCase
{
    public function testSchemaDriftDetectorFlagsBreakingRemovalsAndTypeNarrowing(): void
    {
        $detector = new SchemaDriftDetector();

        $baseline = [
            'endpoints' => [
                '/invoices' => [
                    'POST' => [
                        'request' => [
                            'type' => 'object',
                            'required' => ['amount'],
                            'properties' => [
                                'amount' => ['type' => 'number'],
                                'currency' => ['type' => 'string', 'enum' => ['USD', 'EUR', 'INR']],
                                'memo' => ['type' => 'string', 'max_length' => 255],
                            ],
                        ],
                        'response' => [
                            'type' => 'object',
                            'required' => ['id', 'status'],
                            'properties' => [
                                'id' => ['type' => 'string'],
                                'status' => ['type' => 'string'],
                            ],
                        ],
                    ],
                ],
                '/legacy' => [
                    'GET' => [
                        'response' => ['type' => 'object', 'properties' => []],
                    ],
                ],
            ],
        ];

        $candidate = [
            'endpoints' => [
                '/invoices' => [
                    'POST' => [
                        'request' => [
                            'type' => 'object',
                            'required' => ['amount', 'tax_code'],
                            'properties' => [
                                'amount' => ['type' => 'integer'],
                                'currency' => ['type' => 'string', 'enum' => ['USD', 'EUR']],
                                'memo' => ['type' => 'string', 'max_length' => 64],
                                'tax_code' => ['type' => 'string'],
                            ],
                        ],
                        'response' => [
                            'type' => 'object',
                            'required' => ['id'],
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $report = $detector->compare($baseline, $candidate);

        self::assertSame('fail', $report['drift_status']);
        self::assertTrue($report['has_breaking_drift']);
        self::assertGreaterThanOrEqual(6, $report['breaking_count']);

        $codes = array_column($report['breaking_changes'], 'code');
        self::assertContains('ENDPOINT_REMOVED', $codes);
        self::assertContains('TYPE_NARROWED', $codes);
        self::assertContains('ENUM_VALUE_REMOVED', $codes);
        self::assertContains('CONSTRAINT_TIGHTENED', $codes);
        self::assertContains('REQUIRED_FIELD_ADDED', $codes);
        self::assertContains('FIELD_REMOVED', $codes);
    }

    public function testSchemaDriftDetectorAllowsAdditiveNonBreakingChanges(): void
    {
        $detector = new SchemaDriftDetector();

        $baseline = [
            'endpoints' => [
                '/invoices' => [
                    'GET' => [
                        'response' => [
                            'type' => 'object',
                            'required' => ['id'],
                            'properties' => [
                                'id' => ['type' => 'string'],
                            ],
                        ],
                    ],
                ],
            ],
        ];

        $candidate = [
            'endpoints' => [
                '/invoices' => [
                    'GET' => [
                        'response' => [
                            'type' => 'object',
                            'required' => ['id'],
                            'properties' => [
                                'id' => ['type' => 'string'],
                                'etag' => ['type' => 'string'],
                            ],
                        ],
                    ],
                ],
                '/health' => [
                    'GET' => [
                        'response' => ['type' => 'object', 'properties' => []],
                    ],
                ],
            ],
        ];

        $report = $detector->compare($baseline, $candidate);

        self::assertSame('pass', $report['drift_status']);
        self::assertFalse($report['has_breaking_drift']);
        self::assertSame(0, $report['breaking_count']);
        self::assertSame(2, $report['non_breaking_count']);
    }

    public function testIdorPropertyFuzzerIsDeterministicAndVerifies100PercentDenial(): void
    {
        $fuzzer = new IdorPropertyFuzzer(new TenantAuthorizer());

        $runA = $fuzzer->runIdorFuzzMatrix('tenant-alpha', ['tenant-beta', 'tenant-gamma'], 14, 'seed-42');
        $runB = $fuzzer->runIdorFuzzMatrix('tenant-alpha', ['tenant-beta', 'tenant-gamma'], 14, 'seed-42');

        self::assertTrue($runA['all_denied']);
        self::assertSame(14, $runA['total_vectors']);
        self::assertSame(14, $runA['denied_count']);
        self::assertSame(0, $runA['leaked_count']);
        self::assertSame(1.0, $runA['denial_rate']);
        self::assertSame($runA['vectors'], $runB['vectors']);
    }

    public function testRuntimeSlaValidatorEnforcesUnder480SecondBudget(): void
    {
        $fuzzer = new IdorPropertyFuzzer();

        $within = $fuzzer->evaluateRuntimeSla(215.5);
        self::assertTrue($within['within_sla']);
        self::assertSame(480.0, $within['budget_seconds']);
        self::assertSame(264.5, $within['headroom_seconds']);

        $breached = $fuzzer->evaluateRuntimeSla(480.0);
        self::assertFalse($breached['within_sla']);
        self::assertSame(0.0, $breached['headroom_seconds']);
    }

    public function testChecksumChainComputesAndDetectsTampering(): void
    {
        $chain = new ChecksumChain();

        $p1 = ['b' => 2, 'a' => 1];
        $p1Reordered = ['a' => 1, 'b' => 2];

        $h1 = $chain->compute($p1);
        self::assertSame(64, strlen($h1));
        self::assertTrue($chain->verify($p1Reordered, $h1));

        $p2 = ['step' => 2, 'gate' => 'pass'];
        $h2 = $chain->compute($p2, $h1);

        self::assertTrue($chain->verifyChain([
            ['payload' => $p1, 'audit_checksum' => $h1],
            ['payload' => $p2, 'audit_checksum' => $h2],
        ]));

        self::assertFalse($chain->verifyChain([
            ['payload' => ['a' => 999, 'b' => 2], 'audit_checksum' => $h1],
            ['payload' => $p2, 'audit_checksum' => $h2],
        ]));
    }

    public function testAdapterBlocksSsrfAndOpensCircuitBreakerOnFailures(): void
    {
        $adapter = new AutomatedContractLoadRegressionCiSuiteAdapter(
            standaloneMode: false,
            brokerEndpoint: 'https://pact-broker.example.com/snapshots',
            allowedHosts: ['pact-broker.example.com'],
            failureThreshold: 2,
            transport: static function (): array {
                throw new RuntimeException('upstream timeout');
            }
        );

        try {
            $adapter->validateEndpointUrl('http://127.0.0.1/internal');
            self::fail('Expected SSRF exception for loopback HTTP URL.');
        } catch (DomainException $e) {
            self::assertSame('R20_F15_SSRF_BLOCKED', $e->errorCode());
        }

        try {
            $adapter->validateEndpointUrl("https://pact-broker.example.com/a\r\nX-Injected: 1");
            self::fail('Expected SSRF exception for CRLF in URL.');
        } catch (DomainException $e) {
            self::assertSame('R20_F15_SSRF_BLOCKED', $e->errorCode());
        }

        for ($i = 0; $i < 2; $i++) {
            try {
                $adapter->publish(['record_id' => 'f15_test']);
            } catch (DomainException $e) {
                self::assertSame(503, $e->httpStatus());
            }
        }

        self::assertSame('open', $adapter->circuitState()['state']);
    }
}
