<?php

declare(strict_types=1);

namespace Integrations\N8n;

final class R03CloudEventsDurableWorkflowBridgeSchema
{
    public const CONTRACT_ID = 'OWN-05';

    public const CONTRACT_SCHEMA = 'contracts.workflow.cloudevents.v1';

    public const EVENT_TYPE = CloudEventSigner::EVENT_TYPE;

    public const EVENT_SOURCE = CloudEventSigner::EVENT_SOURCE;

    public const API_BASE_PATH = '/api/v2/invoise_rj/r03-cloudevents-durable-workflow-bridge';

    private const WORKFLOW_KEY_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$/';

    private const IDEMPOTENCY_KEY_PATTERN = '/^[a-zA-Z0-9][a-zA-Z0-9._:-]{3,127}$/';

    private CloudEventSigner $signer;

    public function __construct(CloudEventSigner $signer)
    {
        $this->signer = $signer;
    }

    /**
     * @return array<string, string>
     */
    public function metadata(): array
    {
        return [
            'feature_id' => 'R20-F13',
            'contract_id' => self::CONTRACT_ID,
            'contract_schema' => self::CONTRACT_SCHEMA,
            'cloudevent_specversion' => CloudEventSigner::SPEC_VERSION,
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
     * @return array{workflow_key: string, subject: string, data: array<string, mixed>, target_url: ?string, max_attempts: int}
     */
    public function validateEnqueueInput(array $input): array
    {
        $errors = [];

        $workflowKey = isset($input['workflow_key']) && is_string($input['workflow_key'])
            ? trim($input['workflow_key'])
            : '';
        if ($workflowKey === '' || preg_match(self::WORKFLOW_KEY_PATTERN, $workflowKey) !== 1) {
            $errors['workflow_key'] = 'workflow_key is required and must be 2-128 safe identifier characters.';
        }

        $subject = isset($input['subject']) && is_string($input['subject'])
            ? trim($input['subject'])
            : '';
        if ($subject === '' || strlen($subject) > 255) {
            $errors['subject'] = 'subject is required and must be 1-255 characters.';
        }

        $data = $input['data'] ?? null;
        if (! is_array($data)) {
            $errors['data'] = 'data must be a JSON object.';
            $data = [];
        }

        $targetUrl = null;
        if (array_key_exists('target_url', $input) && $input['target_url'] !== null && $input['target_url'] !== '') {
            if (! is_string($input['target_url'])) {
                $errors['target_url'] = 'target_url must be a valid URL string.';
            } else {
                $targetUrl = trim($input['target_url']);
                if (strlen($targetUrl) > 2048 || filter_var($targetUrl, FILTER_VALIDATE_URL) === false) {
                    $errors['target_url'] = 'target_url must be a valid URL.';
                }
            }
        }

        $maxAttempts = TransactionalOutboxPoller::DEFAULT_MAX_ATTEMPTS;
        if (array_key_exists('max_attempts', $input) && $input['max_attempts'] !== null) {
            if (! is_int($input['max_attempts']) || $input['max_attempts'] < 1 || $input['max_attempts'] > 10) {
                $errors['max_attempts'] = 'max_attempts must be an integer between 1 and 10.';
            } else {
                $maxAttempts = $input['max_attempts'];
            }
        }

        if ($errors !== []) {
            throw DomainException::validation('OWN-05 CloudEvents enqueue payload validation failed.', [
                'contract' => self::CONTRACT_ID,
                'errors' => $errors,
            ]);
        }

        /** @var array<string, mixed> $validatedData */
        $validatedData = $data;

        return [
            'workflow_key' => $workflowKey,
            'subject' => $subject,
            'data' => $validatedData,
            'target_url' => $targetUrl,
            'max_attempts' => $maxAttempts,
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @return array{batch_size: int, simulate_failure: bool, force_degraded: bool}
     */
    public function validatePollInput(array $input): array
    {
        $batchSize = 25;
        if (array_key_exists('batch_size', $input) && $input['batch_size'] !== null) {
            if (! is_int($input['batch_size']) || $input['batch_size'] < 1 || $input['batch_size'] > 100) {
                throw DomainException::validation('batch_size must be an integer between 1 and 100.', [
                    'field' => 'batch_size',
                ]);
            }
            $batchSize = $input['batch_size'];
        }

        $simulateFailure = isset($input['simulate_failure']) && $input['simulate_failure'] === true;
        $forceDegraded = isset($input['force_degraded']) && $input['force_degraded'] === true;

        return [
            'batch_size' => $batchSize,
            'simulate_failure' => $simulateFailure,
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
        return $this->signer->buildEnvelope(
            eventId: $eventId,
            tenantId: $tenantId,
            subject: $subject,
            data: $data,
            idempotencyKey: $idempotencyKey,
            time: $time
        );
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
            'signature',
            'signaturealg',
        ];

        foreach ($requiredStrings as $field) {
            if (! isset($envelope[$field]) || ! is_string($envelope[$field]) || trim($envelope[$field]) === '') {
                return false;
            }
        }

        if ($envelope['specversion'] !== CloudEventSigner::SPEC_VERSION) {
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

        if (! isset($envelope['data']) || ! is_array($envelope['data'])) {
            return false;
        }

        return $this->signer->verifyEnvelope($envelope);
    }
}
