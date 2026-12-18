<?php

declare(strict_types=1);

namespace Integrations\N8n;

use DateTimeImmutable;
use DateTimeZone;

final class CloudEventSigner
{
    public const SPEC_VERSION = '1.0';

    public const EVENT_TYPE = 'com.meridian.r20.r03_cloudevents_durable_workflow_bridge.v1';

    public const EVENT_SOURCE = '/invoise-rj/r20-f13';

    public const CONTRACT_ID = 'OWN-05';

    public const CONTRACT_SCHEMA = 'contracts.workflow.cloudevents.v1';

    public const DATA_CONTENT_TYPE = 'application/json';

    public const SIGNATURE_ALGORITHM = 'HMAC-SHA256';

    private string $signingSecret;

    private string $keyId;

    public function __construct(string $signingSecret, string $keyId = 'r20-f13-k1')
    {
        $secret = trim($signingSecret);
        if ($secret === '') {
            throw DomainException::validation('CloudEvent signing secret must not be empty.', [], 'INVALID_SIGNING_SECRET');
        }

        $this->signingSecret = $secret;
        $this->keyId = trim($keyId) !== '' ? trim($keyId) : 'r20-f13-k1';
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function buildEnvelope(
        string $eventId,
        string $tenantId,
        string $subject,
        array $data,
        string $idempotencyKey,
        ?string $time = null
    ): array {
        $timestamp = $time ?? (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.u\Z');

        $envelope = [
            'specversion' => self::SPEC_VERSION,
            'id' => $eventId,
            'source' => self::EVENT_SOURCE,
            'type' => self::EVENT_TYPE,
            'datacontenttype' => self::DATA_CONTENT_TYPE,
            'dataschema' => self::CONTRACT_SCHEMA,
            'subject' => $subject,
            'time' => $timestamp,
            'tenantid' => $tenantId,
            'idempotencykey' => $idempotencyKey,
            'contractid' => self::CONTRACT_ID,
            'data' => $data,
        ];

        $signature = $this->signEnvelope($envelope);
        $envelope['signaturealg'] = self::SIGNATURE_ALGORITHM;
        $envelope['signaturekid'] = $this->keyId;
        $envelope['signature'] = $signature;

        return $envelope;
    }

    /**
     * @param array<string, mixed> $envelope
     */
    public function signEnvelope(array $envelope): string
    {
        $unsigned = $this->stripSignatureFields($envelope);
        $canonical = ChecksumChain::canonicalize($unsigned);

        return hash_hmac('sha256', $canonical, $this->signingSecret);
    }

    /**
     * @param array<string, mixed> $envelope
     */
    public function verifyEnvelope(array $envelope, ?string $signature = null): bool
    {
        $provided = $signature ?? (isset($envelope['signature']) && is_string($envelope['signature']) ? $envelope['signature'] : null);
        if ($provided === null || $provided === '') {
            return false;
        }

        $expected = $this->signEnvelope($envelope);

        return hash_equals($expected, $provided);
    }

    public function getKeyId(): string
    {
        return $this->keyId;
    }

    /**
     * @param array<string, mixed> $envelope
     * @return array<string, mixed>
     */
    private function stripSignatureFields(array $envelope): array
    {
        unset($envelope['signature'], $envelope['signaturealg'], $envelope['signaturekid']);

        return $envelope;
    }
}
