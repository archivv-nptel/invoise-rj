<?php

declare(strict_types=1);

namespace Sdk\V1;

use DateTimeImmutable;
use DateTimeZone;

final class FrozenV10OpenapiGrpcTypedClientSdksSchema
{
    public const FEATURE_ID = 'R20-F16';

    public const CONTRACT_ID = 'Core-Unique';

    public const CONTRACT_SCHEMA = 'internal.core.v1';

    public const SPEC_VERSION = '1.0';

    public const EVENT_TYPE = 'com.meridian.r20.frozen_v1_0_openapi_grpc_typed_client_sdks.v1';

    public const EVENT_SOURCE = '/invoise-rj/r20-f16';

    public const API_BASE_PATH = '/api/v2/invoise_rj/frozen-v1-0-openapi-grpc-typed-client-sdks';

    private const CLIENT_NAME_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9 ._-]{1,127}$/';

    private const IDEMPOTENCY_KEY_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._:-]{3,127}$/';

    /**
     * @return array<string, string>
     */
    public function metadata(): array
    {
        return [
            'feature_id' => self::FEATURE_ID,
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'frozen_version' => FrozenContractCompatibilityChecker::FROZEN_VERSION,
            'proto_package' => FrozenContractCompatibilityChecker::PROTO_PACKAGE,
            'cloudevent_specversion' => self::SPEC_VERSION,
            'cloudevent_type' => self::EVENT_TYPE,
            'cloudevent_source' => self::EVENT_SOURCE,
            'api_base_path' => self::API_BASE_PATH,
        ];
    }

    public function validateIdempotencyKey(?string $idempotencyKey): string
    {
        if ($idempotencyKey === null) {
            throw DomainException::validation('Idempotency-Key header is required.', [
                'header' => 'Idempotency-Key',
            ], 'IDEMPOTENCY_KEY_REQUIRED');
        }

        $trimmed = trim($idempotencyKey);
        if ($trimmed === '' || preg_match(self::IDEMPOTENCY_KEY_PATTERN, $trimmed) !== 1) {
            throw DomainException::validation('Idempotency-Key must be 4-128 alphanumeric, dot, underscore, colon, or hyphen characters.', [
                'header' => 'Idempotency-Key',
            ], 'INVALID_IDEMPOTENCY_KEY');
        }

        return $trimmed;
    }

    /**
     * @param array<string, mixed> $input
     * @return array{
     *     client_name: string,
     *     scopes: list<string>,
     *     ttl_seconds: int,
     *     sdk_languages: list<string>,
     *     registry_url: ?string,
     *     candidate_contract: ?array<string, mixed>,
     *     force_degraded: bool
     * }
     */
    public function validateIssueGrantInput(array $input): array
    {
        $errors = [];

        $clientName = isset($input['client_name']) && is_string($input['client_name'])
            ? trim($input['client_name'])
            : '';
        if ($clientName === '' || preg_match(self::CLIENT_NAME_PATTERN, $clientName) !== 1) {
            $errors['client_name'] = 'client_name is required and must be 2-128 safe identifier characters.';
        }

        $scopes = [];
        if (! isset($input['scopes']) || ! is_array($input['scopes']) || $input['scopes'] === []) {
            $errors['scopes'] = 'scopes is required and must be a non-empty list of scope strings.';
        } else {
            foreach ($input['scopes'] as $scope) {
                if (! is_string($scope) || trim($scope) === '') {
                    $errors['scopes'] = 'Every scope entry must be a non-empty string.';
                    break;
                }
                $scopes[] = trim($scope);
            }
        }

        $ttlSeconds = ApiKeyGrantManager::DEFAULT_TTL_SECONDS;
        if (array_key_exists('ttl_seconds', $input) && $input['ttl_seconds'] !== null) {
            if (
                ! is_int($input['ttl_seconds'])
                || $input['ttl_seconds'] < ApiKeyGrantManager::MIN_TTL_SECONDS
                || $input['ttl_seconds'] > ApiKeyGrantManager::MAX_TTL_SECONDS
            ) {
                $errors['ttl_seconds'] = 'ttl_seconds must be an integer between 60 and 31536000.';
            } else {
                $ttlSeconds = $input['ttl_seconds'];
            }
        }

        $sdkLanguages = FrozenContractCompatibilityChecker::SUPPORTED_SDK_LANGUAGES;
        if (array_key_exists('sdk_languages', $input) && $input['sdk_languages'] !== null) {
            if (! is_array($input['sdk_languages']) || $input['sdk_languages'] === []) {
                $errors['sdk_languages'] = 'sdk_languages must be a non-empty list of language identifiers.';
            } else {
                $parsedLanguages = [];
                foreach ($input['sdk_languages'] as $language) {
                    if (! is_string($language) || trim($language) === '') {
                        $errors['sdk_languages'] = 'Every sdk_languages entry must be a non-empty string.';
                        break;
                    }
                    $parsedLanguages[] = strtolower(trim($language));
                }
                if (! isset($errors['sdk_languages'])) {
                    $sdkLanguages = $parsedLanguages;
                }
            }
        }

        $registryUrl = null;
        if (array_key_exists('registry_url', $input) && $input['registry_url'] !== null && $input['registry_url'] !== '') {
            if (! is_string($input['registry_url'])) {
                $errors['registry_url'] = 'registry_url must be a valid URL string.';
            } else {
                $registryUrl = trim($input['registry_url']);
                if (strlen($registryUrl) > 2048 || filter_var($registryUrl, FILTER_VALIDATE_URL) === false) {
                    $errors['registry_url'] = 'registry_url must be a valid URL.';
                }
            }
        }

        /** @var array<string, mixed>|null $candidateContract */
        $candidateContract = null;
        if (array_key_exists('candidate_contract', $input) && $input['candidate_contract'] !== null) {
            if (! is_array($input['candidate_contract'])) {
                $errors['candidate_contract'] = 'candidate_contract must be an object.';
            } else {
                /** @var array<string, mixed> $candidateMap */
                $candidateMap = $input['candidate_contract'];
                $candidateContract = $candidateMap;
            }
        }

        $forceDegraded = isset($input['force_degraded']) && $input['force_degraded'] === true;

        if ($errors !== []) {
            throw DomainException::validation('Core-Unique internal.core.v1 grant payload validation failed.', [
                'contract' => self::CONTRACT_ID,
                'schema' => self::CONTRACT_SCHEMA,
                'errors' => $errors,
            ]);
        }

        return [
            'client_name' => $clientName,
            'scopes' => $scopes,
            'ttl_seconds' => $ttlSeconds,
            'sdk_languages' => $sdkLanguages,
            'registry_url' => $registryUrl,
            'candidate_contract' => $candidateContract,
            'force_degraded' => $forceDegraded,
        ];
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildCloudEvent(
        string $eventId,
        string $tenantId,
        string $subject,
        array $data,
        string $idempotencyKey,
        ?string $time = null
    ): array {
        $timestamp = ($time !== null && trim($time) !== '')
            ? trim($time)
            : (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');

        return [
            'specversion' => self::SPEC_VERSION,
            'id' => $eventId,
            'source' => self::EVENT_SOURCE,
            'type' => self::EVENT_TYPE,
            'datacontenttype' => 'application/json',
            'dataschema' => self::CONTRACT_SCHEMA,
            'subject' => $subject,
            'time' => $timestamp,
            'tenantid' => $tenantId,
            'idempotencykey' => $idempotencyKey,
            'contractid' => self::CONTRACT_ID,
            'data' => $data,
        ];
    }

    /**
     * @param array<string, mixed> $envelope
     */
    public function validateCloudEventEnvelope(array $envelope): bool
    {
        $requiredStrings = [
            'specversion',
            'id',
            'source',
            'type',
            'datacontenttype',
            'dataschema',
            'subject',
            'time',
            'tenantid',
            'idempotencykey',
            'contractid',
        ];

        foreach ($requiredStrings as $field) {
            if (! isset($envelope[$field]) || ! is_string($envelope[$field]) || trim($envelope[$field]) === '') {
                return false;
            }
        }

        if ($envelope['specversion'] !== self::SPEC_VERSION) {
            return false;
        }

        if ($envelope['type'] !== self::EVENT_TYPE) {
            return false;
        }

        if ($envelope['source'] !== self::EVENT_SOURCE) {
            return false;
        }

        if ($envelope['contractid'] !== self::CONTRACT_ID || $envelope['dataschema'] !== self::CONTRACT_SCHEMA) {
            return false;
        }

        if ($envelope['datacontenttype'] !== 'application/json') {
            return false;
        }

        return isset($envelope['data']) && is_array($envelope['data']);
    }
}
