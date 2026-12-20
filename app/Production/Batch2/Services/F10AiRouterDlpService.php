<?php

declare(strict_types=1);

namespace App\Production\Batch2\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch2\Repositories\F10AiRouterDlpRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F10: R38 Unified AI Router & DLP Guardrails — Production Execution Kernel.
 *
 * Implements:
 *  - OWN-04 (`contracts.ai.router.openai.v1`) strict schema validation
 *  - Real DLP PII/PCI/Secret Scanner & Guardrail Engine (Luhn-validated credit card PANs,
 *    US SSNs, Indian PANs, API keys/bearer tokens, emails) supporting `redact` and `block` (422)
 *  - Pareto Cost-Latency-Quality Model Routing Optimizer with constraint filtering (422)
 *    and deterministic normalized weighted utility selection
 *  - Per-tenant degraded-mode deterministic sovereign fallback (`local-sovereign-lite`) [SES-2]
 *    while ALWAYS enforcing DLP guardrails
 *  - Live SQL persistence with Idempotency-Key deduplication, optimistic locking (409),
 *    HMAC-SHA256 audit checksum, and CloudEvents 1.0 structured envelope
 */
final class F10AiRouterDlpService
{
    public const EVENT_TYPE = 'com.meridian.r20.r38_unified_ai_router_dlp_guardrails.v1';
    public const SOURCE = '/api/v2/invoise_rj/r38-unified-ai-router-dlp-guardrails';
    public const CONTRACT_SCHEMA = 'contracts.ai.router.openai.v1';
    public const SOVEREIGN_FALLBACK_MODEL = 'local-sovereign-lite';

    /** @var array<int, string> */
    private const ALLOWED_MESSAGE_ROLES = ['system', 'user', 'assistant', 'tool'];

    /** @var array<int, string> */
    private const ALLOWED_DLP_MODES = ['redact', 'block'];

    public function __construct(
        private readonly F10AiRouterDlpRepository $repository,
        private readonly TenantResilienceGuard $resilience,
    ) {
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>, replayed: bool}
     */
    public function execute(
        AuthenticatedPrincipal $principal,
        string $idempotencyKey,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findByIdempotencyKey($principal->tenantId, $idempotencyKey);
        if ($existing !== null) {
            $secret = TenantResilienceGuard::resolveSigningSecret();
            $event = TenantResilienceGuard::buildCloudEvent(
                self::EVENT_TYPE,
                self::SOURCE,
                $principal->tenantId,
                (string) $existing['id'],
                ['replayed' => true, 'status' => $existing['status']],
                $secret,
            );

            return ['record' => $existing, 'event' => $event, 'replayed' => true];
        }

        $validated = $this->validateContractPayload($payload);
        $dlpOutcome = $this->enforceDlpGuardrails($validated);
        $sanitizedPayload = $dlpOutcome['sanitized_payload'];

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $routingResult = $this->routeRequest($sanitizedPayload, $dlpOutcome['dlp_report'], $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $sanitizedPayload,
            'result' => $routingResult,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f10_' . bin2hex(random_bytes(10));
        $quotaUnits = max(1, count($sanitizedPayload['messages']) + ($sanitizedPayload['prompt'] !== null ? 1 : 0));

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $sanitizedPayload,
            result: $routingResult,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: $quotaUnits,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'contract_schema' => self::CONTRACT_SCHEMA,
                'status' => $record['status'],
                'selected_model' => $routingResult['selected_model']['model_id'],
                'dlp_mode' => $sanitizedPayload['dlp_mode'],
                'dlp_findings_count' => $routingResult['dlp']['findings_count'],
                'degraded_fallback_used' => $degraded,
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $record, 'event' => $event, 'replayed' => false];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function list(AuthenticatedPrincipal $principal, int $limit = 50): array
    {
        return $this->repository->listByTenant($principal->tenantId, $limit);
    }

    /**
     * @return array<string, mixed>
     */
    public function get(AuthenticatedPrincipal $principal, string $id): array
    {
        $record = $this->repository->findById($principal->tenantId, $id);
        if ($record === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'AI routing trace record not found.');
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array<string, mixed>
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $validated = $this->validateContractPayload($payload);
        $dlpOutcome = $this->enforceDlpGuardrails($validated);
        $sanitizedPayload = $dlpOutcome['sanitized_payload'];

        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $routingResult = $this->routeRequest($sanitizedPayload, $dlpOutcome['dlp_report'], $degraded);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'version' => $expectedVersion + 1,
            'payload' => $sanitizedPayload,
            'result' => $routingResult,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);

        return $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $degraded ? 'completed_degraded' : 'completed',
            payload: $sanitizedPayload,
            result: $routingResult,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );
    }

    public function delete(AuthenticatedPrincipal $principal, string $id): void
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'AI routing trace record not found.');
        }
    }

    public function consumedQuota(AuthenticatedPrincipal $principal): int
    {
        return $this->repository->getConsumedQuotaUnits($principal->tenantId);
    }

    /**
     * Strict OWN-04 (`contracts.ai.router.openai.v1`) contract schema validation.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *   schema_version: string,
     *   prompt: ?string,
     *   messages: array<int, array{role: string, content: string}>,
     *   dlp_mode: string,
     *   candidates: array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>,
     *   constraints: array{max_cost_per_1k_cents: ?float, max_latency_ms: ?int, min_quality_score: ?float},
     *   weights: array{cost: float, latency: float, quality: float},
     *   temperature: float,
     *   max_tokens: int
     * }
     */
    private function validateContractPayload(array $payload): array
    {
        $rawSchema = $payload['schema_version'] ?? self::CONTRACT_SCHEMA;
        if (! is_string($rawSchema) || trim($rawSchema) !== self::CONTRACT_SCHEMA) {
            throw new ProdFeatureException(
                422,
                'CONTRACT_SCHEMA_VIOLATION',
                sprintf('schema_version must strictly equal %s.', self::CONTRACT_SCHEMA),
            );
        }

        $prompt = null;
        if (array_key_exists('prompt', $payload) && $payload['prompt'] !== null) {
            if (! is_string($payload['prompt']) || trim($payload['prompt']) === '') {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'prompt must be a non-empty string when provided.');
            }
            $prompt = $payload['prompt'];
        }

        $messages = [];
        if (array_key_exists('messages', $payload) && $payload['messages'] !== null) {
            if (! is_array($payload['messages']) || count($payload['messages']) > 200) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'messages must be an array of at most 200 message objects.');
            }
            foreach ($payload['messages'] as $idx => $rawMessage) {
                if (! is_array($rawMessage)) {
                    throw new ProdFeatureException(400, 'VALIDATION_ERROR', "messages[{$idx}] must be an object.");
                }
                $role = $rawMessage['role'] ?? null;
                $content = $rawMessage['content'] ?? null;
                if (
                    ! is_string($role)
                    || ! in_array($role, self::ALLOWED_MESSAGE_ROLES, true)
                    || ! is_string($content)
                    || trim($content) === ''
                ) {
                    throw new ProdFeatureException(
                        400,
                        'VALIDATION_ERROR',
                        "messages[{$idx}] requires a valid role (system|user|assistant|tool) and non-empty string content.",
                    );
                }
                $messages[] = [
                    'role' => $role,
                    'content' => $content,
                ];
            }
        }

        if ($prompt === null && $messages === []) {
            throw new ProdFeatureException(
                400,
                'VALIDATION_ERROR',
                'Either a non-empty prompt or at least one message in messages is required.',
            );
        }

        $rawDlpMode = $payload['dlp_mode'] ?? 'redact';
        if (! is_string($rawDlpMode) || ! in_array($rawDlpMode, self::ALLOWED_DLP_MODES, true)) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'dlp_mode must be either "redact" or "block".');
        }

        $rawCandidates = $payload['candidates'] ?? null;
        if (! is_array($rawCandidates) || $rawCandidates === [] || count($rawCandidates) > 64) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'candidates must contain between 1 and 64 model definitions.');
        }

        $candidates = [];
        foreach ($rawCandidates as $idx => $rawCandidate) {
            if (! is_array($rawCandidate)) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', "candidates[{$idx}] must be an object.");
            }
            $modelId = $rawCandidate['model_id'] ?? null;
            $cost = $rawCandidate['cost_per_1k_cents'] ?? null;
            $latency = $rawCandidate['p95_latency_ms'] ?? null;
            $quality = $rawCandidate['quality_score'] ?? null;

            if (
                ! is_string($modelId)
                || trim($modelId) === ''
                || ! is_numeric($cost)
                || (float) $cost < 0.0
                || ! is_numeric($latency)
                || (int) $latency < 1
                || ! is_numeric($quality)
                || (float) $quality < 0.0
                || (float) $quality > 1.0
            ) {
                throw new ProdFeatureException(
                    400,
                    'VALIDATION_ERROR',
                    "candidates[{$idx}] requires model_id, cost_per_1k_cents >= 0, p95_latency_ms >= 1, and quality_score in [0, 1].",
                );
            }

            $candidates[] = [
                'model_id' => trim($modelId),
                'cost_per_1k_cents' => (float) $cost,
                'p95_latency_ms' => (int) $latency,
                'quality_score' => (float) $quality,
            ];
        }

        $rawConstraints = $payload['constraints'] ?? [];
        if (! is_array($rawConstraints)) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'constraints must be an object.');
        }

        $maxCost = null;
        if (array_key_exists('max_cost_per_1k_cents', $rawConstraints) && $rawConstraints['max_cost_per_1k_cents'] !== null) {
            if (! is_numeric($rawConstraints['max_cost_per_1k_cents']) || (float) $rawConstraints['max_cost_per_1k_cents'] < 0.0) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'constraints.max_cost_per_1k_cents must be >= 0.');
            }
            $maxCost = (float) $rawConstraints['max_cost_per_1k_cents'];
        }

        $maxLatency = null;
        if (array_key_exists('max_latency_ms', $rawConstraints) && $rawConstraints['max_latency_ms'] !== null) {
            if (! is_numeric($rawConstraints['max_latency_ms']) || (int) $rawConstraints['max_latency_ms'] < 1) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'constraints.max_latency_ms must be >= 1.');
            }
            $maxLatency = (int) $rawConstraints['max_latency_ms'];
        }

        $minQuality = null;
        if (array_key_exists('min_quality_score', $rawConstraints) && $rawConstraints['min_quality_score'] !== null) {
            if (
                ! is_numeric($rawConstraints['min_quality_score'])
                || (float) $rawConstraints['min_quality_score'] < 0.0
                || (float) $rawConstraints['min_quality_score'] > 1.0
            ) {
                throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'constraints.min_quality_score must be in [0, 1].');
            }
            $minQuality = (float) $rawConstraints['min_quality_score'];
        }

        $rawWeights = $payload['weights'] ?? ['cost' => 0.34, 'latency' => 0.33, 'quality' => 0.33];
        if (! is_array($rawWeights)) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'weights must be an object with cost, latency, and quality.');
        }

        $wCost = $rawWeights['cost'] ?? 0.34;
        $wLatency = $rawWeights['latency'] ?? 0.33;
        $wQuality = $rawWeights['quality'] ?? 0.33;
        if (
            ! is_numeric($wCost) || (float) $wCost < 0.0
            || ! is_numeric($wLatency) || (float) $wLatency < 0.0
            || ! is_numeric($wQuality) || (float) $wQuality < 0.0
        ) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'weights.cost, weights.latency, and weights.quality must be non-negative numbers.');
        }

        $weightSum = (float) $wCost + (float) $wLatency + (float) $wQuality;
        if ($weightSum <= 0.0) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'Sum of routing weights must be greater than zero.');
        }

        $rawTemp = $payload['temperature'] ?? 0.2;
        if (! is_numeric($rawTemp) || (float) $rawTemp < 0.0 || (float) $rawTemp > 2.0) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'temperature must be between 0.0 and 2.0.');
        }

        $rawMaxTokens = $payload['max_tokens'] ?? 1024;
        if (! is_int($rawMaxTokens) || $rawMaxTokens < 1 || $rawMaxTokens > 128000) {
            throw new ProdFeatureException(400, 'VALIDATION_ERROR', 'max_tokens must be an integer between 1 and 128000.');
        }

        return [
            'schema_version' => self::CONTRACT_SCHEMA,
            'prompt' => $prompt,
            'messages' => $messages,
            'dlp_mode' => $rawDlpMode,
            'candidates' => $candidates,
            'constraints' => [
                'max_cost_per_1k_cents' => $maxCost,
                'max_latency_ms' => $maxLatency,
                'min_quality_score' => $minQuality,
            ],
            'weights' => [
                'cost' => (float) $wCost / $weightSum,
                'latency' => (float) $wLatency / $weightSum,
                'quality' => (float) $wQuality / $weightSum,
            ],
            'temperature' => (float) $rawTemp,
            'max_tokens' => $rawMaxTokens,
        ];
    }

    /**
     * Scans and enforces DLP guardrails across `prompt` and `messages` BEFORE persistence or routing.
     *
     * @param  array{
     *   schema_version: string,
     *   prompt: ?string,
     *   messages: array<int, array{role: string, content: string}>,
     *   dlp_mode: string,
     *   candidates: array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>,
     *   constraints: array{max_cost_per_1k_cents: ?float, max_latency_ms: ?int, min_quality_score: ?float},
     *   weights: array{cost: float, latency: float, quality: float},
     *   temperature: float,
     *   max_tokens: int
     * }  $validated
     * @return array{
     *   sanitized_payload: array{
     *     schema_version: string,
     *     prompt: ?string,
     *     messages: array<int, array{role: string, content: string}>,
     *     dlp_mode: string,
     *     candidates: array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>,
     *     constraints: array{max_cost_per_1k_cents: ?float, max_latency_ms: ?int, min_quality_score: ?float},
     *     weights: array{cost: float, latency: float, quality: float},
     *     temperature: float,
     *     max_tokens: int
     *   },
     *   dlp_report: array{
     *     mode: string,
     *     action_taken: string,
     *     findings_count: int,
     *     finding_types: array<int, string>,
     *     findings: array<int, array{type: string, location: string, fingerprint_sha256: string, redacted_token: string}>
     *   }
     * }
     */
    private function enforceDlpGuardrails(array $validated): array
    {
        $findings = [];
        $sanitizedPrompt = $validated['prompt'];

        if ($sanitizedPrompt !== null) {
            $scan = $this->scanAndRedactText($sanitizedPrompt, 'prompt');
            $sanitizedPrompt = $scan['redacted_text'];
            foreach ($scan['findings'] as $finding) {
                $findings[] = $finding;
            }
        }

        $sanitizedMessages = [];
        foreach ($validated['messages'] as $idx => $message) {
            $scan = $this->scanAndRedactText($message['content'], "messages[{$idx}].content");
            $sanitizedMessages[] = [
                'role' => $message['role'],
                'content' => $scan['redacted_text'],
            ];
            foreach ($scan['findings'] as $finding) {
                $findings[] = $finding;
            }
        }

        $findingTypes = array_values(array_unique(array_map(
            static fn (array $f): string => $f['type'],
            $findings,
        )));

        if ($validated['dlp_mode'] === 'block' && $findings !== []) {
            throw new ProdFeatureException(
                422,
                'DLP_POLICY_VIOLATION',
                sprintf('DLP guardrail blocked request due to %d sensitive finding(s).', count($findings)),
                retryable: false,
                degradedFallbackUsed: false,
                details: [
                    'dlp_mode' => 'block',
                    'findings_count' => count($findings),
                    'finding_types' => $findingTypes,
                ],
            );
        }

        $sanitizedPayload = $validated;
        $sanitizedPayload['prompt'] = $sanitizedPrompt;
        $sanitizedPayload['messages'] = $sanitizedMessages;

        return [
            'sanitized_payload' => $sanitizedPayload,
            'dlp_report' => [
                'mode' => $validated['dlp_mode'],
                'action_taken' => $findings !== [] ? 'redacted' : 'clean',
                'findings_count' => count($findings),
                'finding_types' => $findingTypes,
                'findings' => $findings,
            ],
        ];
    }

    /**
     * Scans a text segment for API keys, emails, Indian PANs, US SSNs, and Luhn-validated credit card PANs.
     *
     * @return array{
     *   redacted_text: string,
     *   findings: array<int, array{type: string, location: string, fingerprint_sha256: string, redacted_token: string}>
     * }
     */
    private function scanAndRedactText(string $text, string $location): array
    {
        $findings = [];
        $current = $text;

        $patterns = [
            'API_KEY' => '/(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9]{16,}|inv_live_[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/',
            'EMAIL' => '/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/',
            'INDIAN_PAN' => '/\b[A-Z]{5}\d{4}[A-Z]\b/',
            'US_SSN' => '/\b\d{3}-\d{2}-\d{4}\b/',
        ];

        foreach ($patterns as $type => $regex) {
            $token = '[REDACTED_' . $type . ']';
            $replaced = preg_replace_callback(
                $regex,
                static function (array $matches) use (&$findings, $type, $location, $token): string {
                    $findings[] = [
                        'type' => $type,
                        'location' => $location,
                        'fingerprint_sha256' => InvoiseCrypto::sha256Hex($matches[0]),
                        'redacted_token' => $token,
                    ];

                    return $token;
                },
                $current,
            );
            if ($replaced !== null) {
                $current = $replaced;
            }
        }

        $ccToken = '[REDACTED_CREDIT_CARD]';
        $ccReplaced = preg_replace_callback(
            '/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/',
            function (array $matches) use (&$findings, $location, $ccToken): string {
                $digits = preg_replace('/[^0-9]/', '', $matches[0]);
                if ($digits === null || ! $this->passesLuhn($digits)) {
                    return $matches[0];
                }

                $findings[] = [
                    'type' => 'CREDIT_CARD',
                    'location' => $location,
                    'fingerprint_sha256' => InvoiseCrypto::sha256Hex($digits),
                    'redacted_token' => $ccToken,
                ];

                return $ccToken;
            },
            $current,
        );
        if ($ccReplaced !== null) {
            $current = $ccReplaced;
        }

        return [
            'redacted_text' => $current,
            'findings' => $findings,
        ];
    }

    private function passesLuhn(string $digits): bool
    {
        $length = strlen($digits);
        if ($length < 13 || $length > 19 || ! ctype_digit($digits)) {
            return false;
        }

        $sum = 0;
        $double = false;
        for ($i = $length - 1; $i >= 0; $i--) {
            $digit = (int) $digits[$i];
            if ($double) {
                $digit *= 2;
                if ($digit > 9) {
                    $digit -= 9;
                }
            }
            $sum += $digit;
            $double = ! $double;
        }

        return ($sum % 10) === 0;
    }

    /**
     * Routes the sanitized request via either sovereign degraded fallback ([SES-2]) or
     * Pareto Cost-Latency-Quality optimization.
     *
     * @param  array{
     *   schema_version: string,
     *   prompt: ?string,
     *   messages: array<int, array{role: string, content: string}>,
     *   dlp_mode: string,
     *   candidates: array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>,
     *   constraints: array{max_cost_per_1k_cents: ?float, max_latency_ms: ?int, min_quality_score: ?float},
     *   weights: array{cost: float, latency: float, quality: float},
     *   temperature: float,
     *   max_tokens: int
     * }  $sanitizedPayload
     * @param  array{
     *   mode: string,
     *   action_taken: string,
     *   findings_count: int,
     *   finding_types: array<int, string>,
     *   findings: array<int, array{type: string, location: string, fingerprint_sha256: string, redacted_token: string}>
     * }  $dlpReport
     * @return array<string, mixed>
     */
    private function routeRequest(array $sanitizedPayload, array $dlpReport, bool $degraded): array
    {
        if ($degraded) {
            $sovereignModel = [
                'model_id' => self::SOVEREIGN_FALLBACK_MODEL,
                'cost_per_1k_cents' => 0.0,
                'p95_latency_ms' => 45,
                'quality_score' => 0.72,
                'utility_score' => 1.0,
            ];

            return [
                'contract_schema' => self::CONTRACT_SCHEMA,
                'routing_mode' => 'sovereign_degraded_fallback',
                'degraded_fallback_used' => true,
                'selected_model' => $sovereignModel,
                'eligible_count' => 1,
                'pareto_frontier' => [$sovereignModel],
                'dlp' => $dlpReport,
                'sanitized_prompt' => $sanitizedPayload['prompt'],
                'sanitized_messages' => $sanitizedPayload['messages'],
            ];
        }

        $constraints = $sanitizedPayload['constraints'];
        $eligible = [];
        foreach ($sanitizedPayload['candidates'] as $candidate) {
            if ($constraints['max_cost_per_1k_cents'] !== null && $candidate['cost_per_1k_cents'] > $constraints['max_cost_per_1k_cents']) {
                continue;
            }
            if ($constraints['max_latency_ms'] !== null && $candidate['p95_latency_ms'] > $constraints['max_latency_ms']) {
                continue;
            }
            if ($constraints['min_quality_score'] !== null && $candidate['quality_score'] < $constraints['min_quality_score']) {
                continue;
            }
            $eligible[] = $candidate;
        }

        if ($eligible === []) {
            throw new ProdFeatureException(
                422,
                'NO_ELIGIBLE_MODELS',
                'No candidate models satisfy the requested cost, latency, and quality constraints.',
                retryable: false,
                degradedFallbackUsed: false,
                details: ['constraints' => $constraints],
            );
        }

        $frontier = $this->computeParetoFrontier($eligible);
        $scoredFrontier = $this->scoreAndRankFrontier($frontier, $sanitizedPayload['weights']);
        $selected = $scoredFrontier[0];

        return [
            'contract_schema' => self::CONTRACT_SCHEMA,
            'routing_mode' => 'pareto_weighted_utility',
            'degraded_fallback_used' => false,
            'selected_model' => $selected,
            'eligible_count' => count($eligible),
            'pareto_frontier' => $scoredFrontier,
            'dlp' => $dlpReport,
            'sanitized_prompt' => $sanitizedPayload['prompt'],
            'sanitized_messages' => $sanitizedPayload['messages'],
        ];
    }

    /**
     * Computes the non-dominated Pareto frontier minimizing cost & latency and maximizing quality.
     *
     * @param  array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>  $eligible
     * @return array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>
     */
    private function computeParetoFrontier(array $eligible): array
    {
        $frontier = [];
        $count = count($eligible);

        for ($i = 0; $i < $count; $i++) {
            $candidate = $eligible[$i];
            $dominated = false;

            for ($j = 0; $j < $count; $j++) {
                if ($i === $j) {
                    continue;
                }
                $other = $eligible[$j];

                $noWorse = $other['cost_per_1k_cents'] <= $candidate['cost_per_1k_cents']
                    && $other['p95_latency_ms'] <= $candidate['p95_latency_ms']
                    && $other['quality_score'] >= $candidate['quality_score'];

                $strictlyBetter = $other['cost_per_1k_cents'] < $candidate['cost_per_1k_cents']
                    || $other['p95_latency_ms'] < $candidate['p95_latency_ms']
                    || $other['quality_score'] > $candidate['quality_score'];

                if ($noWorse && $strictlyBetter) {
                    $dominated = true;
                    break;
                }
            }

            if (! $dominated) {
                $frontier[] = $candidate;
            }
        }

        return $frontier;
    }

    /**
     * Scores Pareto frontier models via normalized weighted utility and sorts deterministically.
     *
     * @param  array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float}>  $frontier
     * @param  array{cost: float, latency: float, quality: float}  $weights
     * @return array<int, array{model_id: string, cost_per_1k_cents: float, p95_latency_ms: int, quality_score: float, utility_score: float}>
     */
    private function scoreAndRankFrontier(array $frontier, array $weights): array
    {
        $first = $frontier[0];
        $minCost = $first['cost_per_1k_cents'];
        $maxCost = $first['cost_per_1k_cents'];
        $minLatency = $first['p95_latency_ms'];
        $maxLatency = $first['p95_latency_ms'];
        $minQuality = $first['quality_score'];
        $maxQuality = $first['quality_score'];

        foreach ($frontier as $item) {
            if ($item['cost_per_1k_cents'] < $minCost) {
                $minCost = $item['cost_per_1k_cents'];
            }
            if ($item['cost_per_1k_cents'] > $maxCost) {
                $maxCost = $item['cost_per_1k_cents'];
            }
            if ($item['p95_latency_ms'] < $minLatency) {
                $minLatency = $item['p95_latency_ms'];
            }
            if ($item['p95_latency_ms'] > $maxLatency) {
                $maxLatency = $item['p95_latency_ms'];
            }
            if ($item['quality_score'] < $minQuality) {
                $minQuality = $item['quality_score'];
            }
            if ($item['quality_score'] > $maxQuality) {
                $maxQuality = $item['quality_score'];
            }
        }

        $costRange = $maxCost - $minCost;
        $latencyRange = $maxLatency - $minLatency;
        $qualityRange = $maxQuality - $minQuality;

        $scored = [];
        foreach ($frontier as $item) {
            $normCost = $costRange > 0.0 ? ($maxCost - $item['cost_per_1k_cents']) / $costRange : 1.0;
            $normLatency = $latencyRange > 0 ? ($maxLatency - $item['p95_latency_ms']) / $latencyRange : 1.0;
            $normQuality = $qualityRange > 0.0 ? ($item['quality_score'] - $minQuality) / $qualityRange : 1.0;

            $utility = round(
                ($weights['cost'] * $normCost)
                + ($weights['latency'] * $normLatency)
                + ($weights['quality'] * $normQuality),
                6,
            );

            $scored[] = [
                'model_id' => $item['model_id'],
                'cost_per_1k_cents' => $item['cost_per_1k_cents'],
                'p95_latency_ms' => $item['p95_latency_ms'],
                'quality_score' => $item['quality_score'],
                'utility_score' => $utility,
            ];
        }

        usort(
            $scored,
            static function (array $a, array $b): int {
                $cmp = $b['utility_score'] <=> $a['utility_score'];
                if ($cmp !== 0) {
                    return $cmp;
                }
                $cmp = $a['cost_per_1k_cents'] <=> $b['cost_per_1k_cents'];
                if ($cmp !== 0) {
                    return $cmp;
                }
                $cmp = $a['p95_latency_ms'] <=> $b['p95_latency_ms'];
                if ($cmp !== 0) {
                    return $cmp;
                }
                $cmp = $b['quality_score'] <=> $a['quality_score'];
                if ($cmp !== 0) {
                    return $cmp;
                }

                return strcmp($a['model_id'], $b['model_id']);
            },
        );

        return $scored;
    }
}
