<?php

declare(strict_types=1);

namespace CiSuite\Quality;

use DateTimeImmutable;
use DateTimeZone;

final class AutomatedContractLoadRegressionCiSuiteSchema
{
    public const CONTRACT_ID = 'Core-Unique';
    public const CONTRACT_SCHEMA = 'internal.core.v1';
    public const CLOUDEVENT_SPECVERSION = '1.0';
    public const CLOUDEVENT_TYPE = 'com.meridian.r20.automated_contract_load_regression_ci_suite.v1';
    public const CLOUDEVENT_SOURCE = '/invoise-rj/r20-f15';
    public const API_BASE_PATH = '/api/v2/invoise_rj/automated-contract-load-regression-ci-suite';

    private const ALLOWED_FIXTURE_KINDS = ['contract', 'load', 'regression', 'security'];

    /**
     * Validates and normalizes an internal.core.v1 CI quality gate run payload.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateRunPayload(array $payload): array
    {
        $suiteName = is_string($payload['suite_name'] ?? null) ? trim($payload['suite_name']) : '';
        if ($suiteName === '' || strlen($suiteName) > 128) {
            throw DomainException::validation('Field suite_name is required and must be 1..128 characters.', [
                'field' => 'suite_name',
            ]);
        }

        $gitSha = is_string($payload['git_sha'] ?? null) && trim($payload['git_sha']) !== ''
            ? trim($payload['git_sha'])
            : 'hermetic-head';
        if (strlen($gitSha) > 64) {
            throw DomainException::validation('Field git_sha must be at most 64 characters.', [
                'field' => 'git_sha',
            ]);
        }

        $rawFixtures = $payload['fixtures'] ?? null;
        if (!is_array($rawFixtures) || $rawFixtures === [] || !array_is_list($rawFixtures)) {
            throw DomainException::validation('Field fixtures must be a non-empty list of hermetic fixture objects.', [
                'field' => 'fixtures',
            ]);
        }

        $normalizedFixtures = [];
        foreach ($rawFixtures as $index => $fixture) {
            if (!is_array($fixture)) {
                throw DomainException::validation('Each fixture entry must be an object.', [
                    'field' => 'fixtures.' . $index,
                ]);
            }

            $name = is_string($fixture['name'] ?? null) ? trim($fixture['name']) : '';
            if ($name === '' || strlen($name) > 128) {
                throw DomainException::validation('Each fixture requires a non-empty name (1..128 chars).', [
                    'field' => 'fixtures.' . $index . '.name',
                ]);
            }

            $kind = is_string($fixture['kind'] ?? null) ? strtolower(trim($fixture['kind'])) : 'regression';
            if (!in_array($kind, self::ALLOWED_FIXTURE_KINDS, true)) {
                throw DomainException::validation('Fixture kind must be one of contract, load, regression, security.', [
                    'field' => 'fixtures.' . $index . '.kind',
                ]);
            }

            if (!isset($fixture['duration_seconds']) || !is_numeric($fixture['duration_seconds']) || (float) $fixture['duration_seconds'] < 0.0) {
                throw DomainException::validation('Each fixture requires a non-negative numeric duration_seconds.', [
                    'field' => 'fixtures.' . $index . '.duration_seconds',
                ]);
            }

            $passed = ($fixture['passed'] ?? true) === true;

            $normalizedFixtures[] = [
                'name' => $name,
                'kind' => $kind,
                'duration_seconds' => round((float) $fixture['duration_seconds'], 3),
                'passed' => $passed,
            ];
        }

        $baselineSchema = [];
        if (array_key_exists('baseline_schema', $payload)) {
            if (!is_array($payload['baseline_schema'])) {
                throw DomainException::validation('Field baseline_schema must be an object.', [
                    'field' => 'baseline_schema',
                ]);
            }
            $baselineSchema = $payload['baseline_schema'];
        }

        $candidateSchema = [];
        if (array_key_exists('candidate_schema', $payload)) {
            if (!is_array($payload['candidate_schema'])) {
                throw DomainException::validation('Field candidate_schema must be an object.', [
                    'field' => 'candidate_schema',
                ]);
            }
            $candidateSchema = $payload['candidate_schema'];
        }

        $idorConfig = [
            'target_tenants' => [],
            'vector_count' => IdorPropertyFuzzer::DEFAULT_VECTOR_COUNT,
            'seed' => 'r20-f15-hermetic-seed',
        ];
        if (isset($payload['idor_fuzz_config']) && is_array($payload['idor_fuzz_config'])) {
            $rawIdor = $payload['idor_fuzz_config'];
            if (isset($rawIdor['target_tenants'])) {
                if (!is_array($rawIdor['target_tenants'])) {
                    throw DomainException::validation('Field idor_fuzz_config.target_tenants must be a list of strings.', [
                        'field' => 'idor_fuzz_config.target_tenants',
                    ]);
                }
                $tenants = [];
                foreach ($rawIdor['target_tenants'] as $t) {
                    if (is_string($t) && trim($t) !== '') {
                        $tenants[] = trim($t);
                    }
                }
                $idorConfig['target_tenants'] = $tenants;
            }
            if (isset($rawIdor['vector_count'])) {
                if (!is_numeric($rawIdor['vector_count']) || (int) $rawIdor['vector_count'] < 4 || (int) $rawIdor['vector_count'] > 64) {
                    throw DomainException::validation('Field idor_fuzz_config.vector_count must be between 4 and 64.', [
                        'field' => 'idor_fuzz_config.vector_count',
                    ]);
                }
                $idorConfig['vector_count'] = (int) $rawIdor['vector_count'];
            }
            if (is_string($rawIdor['seed'] ?? null) && trim($rawIdor['seed']) !== '') {
                $idorConfig['seed'] = trim($rawIdor['seed']);
            }
        }

        $observedRuntimeSeconds = null;
        if (array_key_exists('observed_runtime_seconds', $payload) && $payload['observed_runtime_seconds'] !== null) {
            if (!is_numeric($payload['observed_runtime_seconds']) || (float) $payload['observed_runtime_seconds'] < 0.0) {
                throw DomainException::validation('Field observed_runtime_seconds must be a non-negative number.', [
                    'field' => 'observed_runtime_seconds',
                ]);
            }
            $observedRuntimeSeconds = round((float) $payload['observed_runtime_seconds'], 3);
        }

        $runtimeSlaBudgetSeconds = null;
        if (array_key_exists('runtime_sla_budget_seconds', $payload) && $payload['runtime_sla_budget_seconds'] !== null) {
            if (
                !is_numeric($payload['runtime_sla_budget_seconds'])
                || (float) $payload['runtime_sla_budget_seconds'] <= 0.0
                || (float) $payload['runtime_sla_budget_seconds'] > IdorPropertyFuzzer::MAX_RUNTIME_SLA_SECONDS
            ) {
                throw DomainException::validation('Field runtime_sla_budget_seconds must be in (0, 480].', [
                    'field' => 'runtime_sla_budget_seconds',
                ]);
            }
            $runtimeSlaBudgetSeconds = round((float) $payload['runtime_sla_budget_seconds'], 3);
        }

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'suite_name' => $suiteName,
            'git_sha' => $gitSha,
            'fixtures' => $normalizedFixtures,
            'baseline_schema' => $baselineSchema,
            'candidate_schema' => $candidateSchema,
            'idor_fuzz_config' => $idorConfig,
            'observed_runtime_seconds' => $observedRuntimeSeconds,
            'runtime_sla_budget_seconds' => $runtimeSlaBudgetSeconds,
        ];
    }

    /**
     * Builds a CloudEvents 1.0 envelope for R20-F15 (Core-Unique / internal.core.v1).
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $recordId,
        string $tenantId,
        array $data,
        string $auditChecksum,
        ?string $timestamp = null
    ): array {
        $time = $timestamp ?? (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format(DATE_RFC3339);

        return [
            'specversion' => self::CLOUDEVENT_SPECVERSION,
            'id' => $recordId,
            'source' => self::CLOUDEVENT_SOURCE,
            'type' => self::CLOUDEVENT_TYPE,
            'datacontenttype' => 'application/json',
            'subject' => 'tenant/' . $tenantId . '/snapshot/' . $recordId,
            'time' => $time,
            'contractid' => self::CONTRACT_ID,
            'contractschema' => self::CONTRACT_SCHEMA,
            'tenantid' => $tenantId,
            'auditchecksum' => $auditChecksum,
            'data' => $data,
        ];
    }

    /**
     * Validates a CloudEvents 1.0 envelope against R20-F15 contract requirements.
     *
     * @param array<string, mixed> $event
     */
    public function validateCloudEvent(array $event): bool
    {
        if (($event['specversion'] ?? null) !== self::CLOUDEVENT_SPECVERSION) {
            return false;
        }
        if (($event['type'] ?? null) !== self::CLOUDEVENT_TYPE) {
            return false;
        }
        if (($event['source'] ?? null) !== self::CLOUDEVENT_SOURCE) {
            return false;
        }
        if (($event['datacontenttype'] ?? null) !== 'application/json') {
            return false;
        }
        if (($event['contractid'] ?? null) !== self::CONTRACT_ID) {
            return false;
        }
        if (($event['contractschema'] ?? null) !== self::CONTRACT_SCHEMA) {
            return false;
        }

        foreach (['id', 'subject', 'time', 'tenantid', 'auditchecksum'] as $requiredString) {
            if (!is_string($event[$requiredString] ?? null) || trim($event[$requiredString]) === '') {
                return false;
            }
        }

        if (strlen((string) $event['auditchecksum']) !== 64) {
            return false;
        }

        return isset($event['data']) && is_array($event['data']);
    }
}
