<?php

declare(strict_types=1);

namespace Telemetry\Otel;

use DateTimeImmutable;
use DateTimeZone;

final class R07TelemetryErrorUsageMeteringHookSchema
{
    public const CONTRACT_ID = 'OWN-14';
    public const CONTRACT_SCHEMA = 'contracts.telemetry.otel.v1';
    public const CLOUDEVENT_SPECVERSION = '1.0';
    public const CLOUDEVENT_TYPE = 'com.meridian.r20.r07_telemetry_error_usage_metering_hook.v1';
    public const CLOUDEVENT_SOURCE = '/invoise-rj/r20-f11';
    public const API_BASE_PATH = '/api/v2/invoise_rj/r07-telemetry-error-usage-metering-hook';

    private const ALLOWED_SPAN_STATUSES = ['OK', 'ERROR', 'UNSET'];

    /**
     * Validates and normalizes an OWN-14 telemetry ingest payload.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function validateIngestPayload(array $payload): array
    {
        $serviceName = is_string($payload['service_name'] ?? null) ? trim($payload['service_name']) : '';
        if ($serviceName === '' || strlen($serviceName) > 128) {
            throw DomainException::validation('Field service_name is required and must be 1..128 characters.', [
                'field' => 'service_name',
            ]);
        }

        $environment = is_string($payload['environment'] ?? null) && trim($payload['environment']) !== ''
            ? trim($payload['environment'])
            : 'production';

        $windowSeconds = 300;
        if (array_key_exists('window_seconds', $payload)) {
            if (!is_int($payload['window_seconds']) && !is_numeric($payload['window_seconds'])) {
                throw DomainException::validation('Field window_seconds must be an integer between 1 and 86400.', [
                    'field' => 'window_seconds',
                ]);
            }
            $windowSeconds = (int) $payload['window_seconds'];
            if ($windowSeconds < 1 || $windowSeconds > 86400) {
                throw DomainException::validation('Field window_seconds must be between 1 and 86400.', [
                    'field' => 'window_seconds',
                ]);
            }
        }

        $rawSpans = $payload['spans'] ?? null;
        if (!is_array($rawSpans) || $rawSpans === [] || !array_is_list($rawSpans)) {
            throw DomainException::validation('Field spans must be a non-empty list of span objects.', [
                'field' => 'spans',
            ]);
        }

        $normalizedSpans = [];
        foreach ($rawSpans as $index => $span) {
            if (!is_array($span)) {
                throw DomainException::validation('Each span entry must be an object.', [
                    'field' => 'spans.' . $index,
                ]);
            }

            $traceId = is_string($span['trace_id'] ?? null) ? trim($span['trace_id']) : '';
            $spanId = is_string($span['span_id'] ?? null) ? trim($span['span_id']) : '';
            $operation = is_string($span['operation'] ?? null) ? trim($span['operation']) : '';

            if ($traceId === '' || $spanId === '' || $operation === '') {
                throw DomainException::validation('Each span requires non-empty trace_id, span_id, and operation.', [
                    'field' => 'spans.' . $index,
                ]);
            }

            if (!isset($span['duration_ms']) || !is_numeric($span['duration_ms']) || (float) $span['duration_ms'] < 0.0) {
                throw DomainException::validation('Each span requires a non-negative numeric duration_ms.', [
                    'field' => 'spans.' . $index . '.duration_ms',
                ]);
            }

            $status = is_string($span['status'] ?? null) ? strtoupper(trim($span['status'])) : 'OK';
            if (!in_array($status, self::ALLOWED_SPAN_STATUSES, true)) {
                throw DomainException::validation('Span status must be one of OK, ERROR, UNSET.', [
                    'field' => 'spans.' . $index . '.status',
                ]);
            }

            $costUsd = 0.0;
            if (array_key_exists('cost_usd', $span)) {
                if (!is_numeric($span['cost_usd']) || (float) $span['cost_usd'] < 0.0) {
                    throw DomainException::validation('Span cost_usd must be a non-negative number.', [
                        'field' => 'spans.' . $index . '.cost_usd',
                    ]);
                }
                $costUsd = round((float) $span['cost_usd'], 6);
            }

            $tokensTotal = 0;
            if (array_key_exists('tokens_total', $span)) {
                if (!is_numeric($span['tokens_total']) || (int) $span['tokens_total'] < 0) {
                    throw DomainException::validation('Span tokens_total must be a non-negative integer.', [
                        'field' => 'spans.' . $index . '.tokens_total',
                    ]);
                }
                $tokensTotal = (int) $span['tokens_total'];
            }

            $normalizedSpan = [
                'trace_id' => $traceId,
                'span_id' => $spanId,
                'operation' => $operation,
                'service' => is_string($span['service'] ?? null) && trim($span['service']) !== ''
                    ? trim($span['service'])
                    : $serviceName,
                'duration_ms' => round((float) $span['duration_ms'], 3),
                'status' => $status,
                'error' => ($span['error'] ?? false) === true,
                'cost_anomaly' => ($span['cost_anomaly'] ?? false) === true,
                'cost_usd' => $costUsd,
                'tokens_total' => $tokensTotal,
            ];

            if (isset($span['http_status']) && is_numeric($span['http_status'])) {
                $normalizedSpan['http_status'] = (int) $span['http_status'];
            }
            if (is_string($span['error_code'] ?? null) && trim($span['error_code']) !== '') {
                $normalizedSpan['error_code'] = trim($span['error_code']);
            }
            if (is_string($span['exception_type'] ?? null) && trim($span['exception_type']) !== '') {
                $normalizedSpan['exception_type'] = trim($span['exception_type']);
            }
            if (isset($span['attributes']) && is_array($span['attributes'])) {
                $normalizedSpan['attributes'] = $span['attributes'];
            }

            $normalizedSpans[] = $normalizedSpan;
        }

        $usageMetrics = [];
        if (isset($payload['usage_metrics']) && is_array($payload['usage_metrics'])) {
            $usageMetrics = $payload['usage_metrics'];
        }

        $sloConfig = [];
        if (isset($payload['slo_config']) && is_array($payload['slo_config'])) {
            $sloConfig = $payload['slo_config'];
            if (isset($sloConfig['slo_target'])) {
                if (!is_numeric($sloConfig['slo_target']) || (float) $sloConfig['slo_target'] <= 0.5 || (float) $sloConfig['slo_target'] > 0.999999) {
                    throw DomainException::validation('Field slo_config.slo_target must be in (0.5, 0.999999].', [
                        'field' => 'slo_config.slo_target',
                    ]);
                }
            }
            if (isset($sloConfig['nominal_sample_rate'])) {
                if (!is_numeric($sloConfig['nominal_sample_rate']) || (float) $sloConfig['nominal_sample_rate'] < 0.0 || (float) $sloConfig['nominal_sample_rate'] > 1.0) {
                    throw DomainException::validation('Field slo_config.nominal_sample_rate must be between 0.0 and 1.0.', [
                        'field' => 'slo_config.nominal_sample_rate',
                    ]);
                }
            }
        }

        $observedCpuOverheadPct = null;
        if (array_key_exists('observed_cpu_overhead_pct', $payload) && $payload['observed_cpu_overhead_pct'] !== null) {
            if (!is_numeric($payload['observed_cpu_overhead_pct']) || (float) $payload['observed_cpu_overhead_pct'] < 0.0 || (float) $payload['observed_cpu_overhead_pct'] > 100.0) {
                throw DomainException::validation('Field observed_cpu_overhead_pct must be between 0.0 and 100.0.', [
                    'field' => 'observed_cpu_overhead_pct',
                ]);
            }
            $observedCpuOverheadPct = (float) $payload['observed_cpu_overhead_pct'];
        }

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'service_name' => $serviceName,
            'environment' => $environment,
            'window_seconds' => $windowSeconds,
            'spans' => $normalizedSpans,
            'usage_metrics' => $usageMetrics,
            'slo_config' => $sloConfig,
            'observed_cpu_overhead_pct' => $observedCpuOverheadPct,
        ];
    }

    /**
     * Builds a CloudEvents 1.0 envelope for R20-F11 (OWN-14).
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
            'subject' => 'tenant/' . $tenantId . '/window/' . $recordId,
            'time' => $time,
            'contractid' => self::CONTRACT_ID,
            'contractschema' => self::CONTRACT_SCHEMA,
            'tenantid' => $tenantId,
            'auditchecksum' => $auditChecksum,
            'data' => $data,
        ];
    }

    /**
     * Validates a CloudEvents 1.0 envelope against R20-F11 OWN-14 contract requirements.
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
