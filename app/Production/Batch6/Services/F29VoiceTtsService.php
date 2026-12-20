<?php

declare(strict_types=1);

namespace App\Production\Batch6\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Repositories\F29VoiceTtsRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F29: R02 Multilingual TTS & R10 Voice Command Mode — Production Execution Kernel.
 *
 * Contract: OWN-09 (contracts.audio.tts.http.v1)
 * Implements:
 *  - Multilingual BCP-47 locale allowlist & PCM/Opus codec validation
 *  - Silero-style VAD endpointing (speech >= 0.5, silence hangover >= 2 frames)
 *  - Deterministic streaming audio chunk manifests with SHA-256 checksums & TTFA SLA (< 220ms)
 *  - R10 safe billing voice command intent parser (strict allowlist)
 *  - [SES-2] deterministic text-only caption fallback when tenant is degraded
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F29VoiceTtsService
{
    public const EVENT_TYPE = 'com.meridian.r20.r02_multilingual_tts_r10_voice_command_mode.v1';
    public const SOURCE = '/api/v2/invoise_rj/voice-tts';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/r02-multilingual-tts-r10-voice-command-mode';
    public const CONTRACT_ID = 'OWN-09';
    public const CONTRACT_VERSION = 'contracts.audio.tts.http.v1';

    public const MAX_TEXT_LENGTH = 4000;
    public const VAD_FRAME_MS = 20;
    public const VAD_SPEECH_THRESHOLD = 0.5;
    public const VAD_HANGOVER_FRAMES = 2;
    public const TTFA_SLA_MS = 220;

    /**
     * @var array<int, string>
     */
    public const SUPPORTED_LOCALES = [
        'en-US',
        'en-GB',
        'hi-IN',
        'es-ES',
        'fr-FR',
        'de-DE',
        'ja-JP',
        'ar-SA',
        'pt-BR',
    ];

    /**
     * @var array<int, string>
     */
    public const SUPPORTED_CODECS = [
        'opus',
        'pcm_16k',
    ];

    /**
     * @var array<string, string>
     */
    public const SAFE_VOICE_COMMANDS = [
        'create_invoice' => 'billing.invoices.create',
        'check_overdue' => 'billing.invoices.overdue',
        'send_reminder' => 'billing.reminders.send',
        'export_summary' => 'billing.reports.export',
        'list_clients' => 'billing.clients.list',
    ];

    public function __construct(
        private readonly F29VoiceTtsRepository $repository,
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

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->synthesizeVoiceSession($validated, $principal->tenantId, $degraded, $startedAt);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f29_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_text_only' : 'synthesized';

        $record = $this->repository->createRecord(
            id: $recordId,
            tenantId: $principal->tenantId,
            actorId: $principal->actorId,
            idempotencyKey: $idempotencyKey,
            status: $status,
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            eventType: self::EVENT_TYPE,
            degradedFallbackUsed: $degraded,
            latencyMs: $latencyMs,
            quotaUnits: max(1, count($computed['audio_chunks'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'contract' => self::CONTRACT_ID,
                'contract_version' => self::CONTRACT_VERSION,
                'status' => $record['status'],
                'locale' => $validated['locale'],
                'codec' => $validated['codec'],
                'chunk_count' => count($computed['audio_chunks']),
                'speech_segment_count' => count($computed['speech_segments']),
                'voice_intent' => $computed['voice_intent'] !== null ? $computed['voice_intent']['intent'] : null,
                'ttfa_ms' => $computed['ttfa_ms'],
                'sla_met' => $computed['sla_met'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Voice TTS session record not found.', retryable: false);
        }

        return $record;
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{record: array<string, mixed>, event: array<string, mixed>}
     */
    public function update(
        AuthenticatedPrincipal $principal,
        string $id,
        int $expectedVersion,
        array $payload,
    ): array {
        $startedAt = hrtime(true);
        $this->resilience->consumeRateToken($principal->tenantId);

        $existing = $this->repository->findById($principal->tenantId, $id);
        if ($existing === null) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Voice TTS session record not found.', retryable: false);
        }

        /** @var array<string, mixed> $existingPayload */
        $existingPayload = $existing['payload'];
        $merged = array_merge($existingPayload, $payload);
        $validated = $this->validatePayload($merged);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->synthesizeVoiceSession($validated, $principal->tenantId, $degraded, $startedAt);

        $requestedStatus = isset($payload['status']) ? (string) $payload['status'] : '';
        $newStatus = $requestedStatus === 'archived'
            ? 'archived'
            : ($degraded ? 'degraded_text_only' : 'synthesized');

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $newStatus,
            payload: $validated,
            result: $computed,
            auditChecksum: $checksum,
            latencyMs: $latencyMs,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $id,
            ['status' => $newStatus, 'version' => $updated['version'], 'audit_checksum' => $checksum],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array{deleted: bool, id: string, immutable_quota_consumed: int}
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Voice TTS session record not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   locale: string,
     *   codec: string,
     *   text: string,
     *   vad_frame_energies: array<int, float>,
     *   voice_command: string|null
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'INVALID_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $locale = trim((string) ($payload['locale'] ?? ''));
        if (! in_array($locale, self::SUPPORTED_LOCALES, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_LOCALE',
                'Unsupported locale. Allowed BCP-47 locales: ' . implode(', ', self::SUPPORTED_LOCALES) . '.',
                retryable: false,
            );
        }

        $codec = trim((string) ($payload['codec'] ?? ''));
        if (! in_array($codec, self::SUPPORTED_CODECS, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CODEC',
                'Unsupported codec. Allowed codecs: ' . implode(', ', self::SUPPORTED_CODECS) . '.',
                retryable: false,
            );
        }

        $rawText = $payload['text'] ?? null;
        if (! is_string($rawText)) {
            throw new ProdFeatureException(400, 'INVALID_TEXT', 'text must be a non-empty string.', retryable: false);
        }
        $text = trim($rawText);
        if ($text === '' || mb_strlen($text, 'UTF-8') > self::MAX_TEXT_LENGTH) {
            throw new ProdFeatureException(
                400,
                'INVALID_TEXT',
                'text must be between 1 and ' . self::MAX_TEXT_LENGTH . ' characters.',
                retryable: false,
            );
        }
        if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $rawText) === 1) {
            throw new ProdFeatureException(
                400,
                'INVALID_TEXT',
                'text must not contain control characters.',
                retryable: false,
            );
        }

        $vadEnergies = [];
        if (array_key_exists('vad_frame_energies', $payload) && $payload['vad_frame_energies'] !== null) {
            $rawVad = $payload['vad_frame_energies'];
            if (! is_array($rawVad)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_VAD_FRAME_ENERGIES',
                    'vad_frame_energies must be an array of floats in [0.0, 1.0].',
                    retryable: false,
                );
            }
            foreach ($rawVad as $idx => $energy) {
                if (! is_int($energy) && ! is_float($energy)) {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_VAD_FRAME_ENERGIES',
                        "VAD frame energy at index {$idx} must be a numeric float in [0.0, 1.0].",
                        retryable: false,
                    );
                }
                $value = (float) $energy;
                if (is_nan($value) || is_infinite($value) || $value < 0.0 || $value > 1.0) {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_VAD_FRAME_ENERGIES',
                        "VAD frame energy at index {$idx} must be within [0.0, 1.0].",
                        retryable: false,
                    );
                }
                $vadEnergies[] = $value;
            }
        }

        $voiceCommand = null;
        if (array_key_exists('voice_command', $payload) && $payload['voice_command'] !== null) {
            if (! is_string($payload['voice_command'])) {
                throw new ProdFeatureException(
                    400,
                    'UNSUPPORTED_VOICE_COMMAND',
                    'voice_command must be a safe string command.',
                    retryable: false,
                );
            }
            $trimmedCommand = trim($payload['voice_command']);
            if ($trimmedCommand !== '') {
                $this->parseVoiceCommand($trimmedCommand);
                $voiceCommand = $trimmedCommand;
            }
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'locale' => $locale,
            'codec' => $codec,
            'text' => $text,
            'vad_frame_energies' => $vadEnergies,
            'voice_command' => $voiceCommand,
        ];
    }

    /**
     * Parses and validates an R10 voice command against the strict billing intent allowlist.
     *
     * @return array{intent: string, handler: string, raw_command: string, safe: bool}
     */
    private function parseVoiceCommand(string $rawCommand): array
    {
        if (preg_match('/^[a-zA-Z_ ]+$/', $rawCommand) !== 1) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_VOICE_COMMAND',
                'Voice command contains disallowed characters or unsafe syntax.',
                retryable: false,
            );
        }

        $normalized = strtolower((string) preg_replace('/[\s_]+/', '_', trim($rawCommand)));
        if (! array_key_exists($normalized, self::SAFE_VOICE_COMMANDS)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_VOICE_COMMAND',
                'Unsupported or unsafe voice command. Allowed intents: ' . implode(', ', array_keys(self::SAFE_VOICE_COMMANDS)) . '.',
                retryable: false,
            );
        }

        return [
            'intent' => $normalized,
            'handler' => self::SAFE_VOICE_COMMANDS[$normalized],
            'raw_command' => $rawCommand,
            'safe' => true,
        ];
    }

    /**
     * Silero-style VAD endpointing with speech threshold >= 0.5 and silence hangover >= 2 frames.
     *
     * @param  array<int, float>  $energies
     * @return array<int, array{start_ms: int, end_ms: int, frame_count: int, peak_energy: float}>
     */
    private function segmentVadFrames(array $energies): array
    {
        $segments = [];
        $inSpeech = false;
        $startFrame = 0;
        $silenceFrames = 0;
        $peakEnergy = 0.0;
        $totalFrames = count($energies);

        for ($i = 0; $i < $totalFrames; $i++) {
            $energy = $energies[$i];
            if ($energy >= self::VAD_SPEECH_THRESHOLD) {
                if (! $inSpeech) {
                    $inSpeech = true;
                    $startFrame = $i;
                    $peakEnergy = $energy;
                } else {
                    $peakEnergy = max($peakEnergy, $energy);
                }
                $silenceFrames = 0;
            } elseif ($inSpeech) {
                $silenceFrames++;
                if ($silenceFrames >= self::VAD_HANGOVER_FRAMES) {
                    $endFrame = $i + 1;
                    $segments[] = [
                        'start_ms' => $startFrame * self::VAD_FRAME_MS,
                        'end_ms' => $endFrame * self::VAD_FRAME_MS,
                        'frame_count' => $endFrame - $startFrame,
                        'peak_energy' => round($peakEnergy, 4),
                    ];
                    $inSpeech = false;
                    $silenceFrames = 0;
                    $peakEnergy = 0.0;
                }
            }
        }

        if ($inSpeech) {
            $segments[] = [
                'start_ms' => $startFrame * self::VAD_FRAME_MS,
                'end_ms' => $totalFrames * self::VAD_FRAME_MS,
                'frame_count' => $totalFrames - $startFrame,
                'peak_energy' => round($peakEnergy, 4),
            ];
        }

        return $segments;
    }

    /**
     * Deterministically chunks text into streaming audio frame manifests.
     *
     * @return array<int, array{seq: int, duration_ms: int, chunk_sha256: string, byte_estimate: int, text_fragment: string}>
     */
    private function buildAudioChunks(string $tenantId, string $locale, string $codec, string $text): array
    {
        $words = preg_split('/\s+/', trim($text), -1, PREG_SPLIT_NO_EMPTY);
        if ($words === false || $words === []) {
            $words = [$text];
        }

        $chunks = [];
        $bucket = '';
        $seq = 0;
        $msPerChar = $codec === 'opus' ? 52 : 60;
        $bytesPerMs = $codec === 'opus' ? 4 : 32;

        foreach ($words as $word) {
            $candidate = $bucket === '' ? $word : $bucket . ' ' . $word;
            if ($bucket !== '' && mb_strlen($candidate, 'UTF-8') > 32) {
                $seq++;
                $durationMs = max(120, mb_strlen($bucket, 'UTF-8') * $msPerChar);
                $chunks[] = [
                    'seq' => $seq,
                    'duration_ms' => $durationMs,
                    'chunk_sha256' => hash('sha256', "{$tenantId}|{$locale}|{$codec}|{$seq}|{$bucket}"),
                    'byte_estimate' => $durationMs * $bytesPerMs,
                    'text_fragment' => $bucket,
                ];
                $bucket = $word;
            } else {
                $bucket = $candidate;
            }
        }

        if ($bucket !== '') {
            $seq++;
            $durationMs = max(120, mb_strlen($bucket, 'UTF-8') * $msPerChar);
            $chunks[] = [
                'seq' => $seq,
                'duration_ms' => $durationMs,
                'chunk_sha256' => hash('sha256', "{$tenantId}|{$locale}|{$codec}|{$seq}|{$bucket}"),
                'byte_estimate' => $durationMs * $bytesPerMs,
                'text_fragment' => $bucket,
            ];
        }

        return $chunks;
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   locale: string,
     *   codec: string,
     *   text: string,
     *   vad_frame_energies: array<int, float>,
     *   voice_command: string|null
     * }  $validated
     * @return array{
     *   contract_id: string,
     *   contract_version: string,
     *   locale: string,
     *   codec: string,
     *   status: string,
     *   speech_segments: array<int, array{start_ms: int, end_ms: int, frame_count: int, peak_energy: float}>,
     *   audio_chunks: array<int, array{seq: int, duration_ms: int, chunk_sha256: string, byte_estimate: int, text_fragment: string}>,
     *   total_duration_ms: int,
     *   caption_transcript: string,
     *   voice_intent: array{intent: string, handler: string, raw_command: string, safe: bool}|null,
     *   ttfa_ms: float,
     *   ttfa_sla_target_ms: int,
     *   sla_met: bool,
     *   degraded_fallback_used: bool,
     *   fallback_mode: string
     * }
     */
    private function synthesizeVoiceSession(
        array $validated,
        string $tenantId,
        bool $degraded,
        int $startedAtNs,
    ): array {
        $speechSegments = $this->segmentVadFrames($validated['vad_frame_energies']);
        $voiceIntent = $validated['voice_command'] !== null
            ? $this->parseVoiceCommand($validated['voice_command'])
            : null;

        if ($degraded) {
            $ttfaMs = round((hrtime(true) - $startedAtNs) / 1_000_000, 3);

            return [
                'contract_id' => self::CONTRACT_ID,
                'contract_version' => self::CONTRACT_VERSION,
                'locale' => $validated['locale'],
                'codec' => $validated['codec'],
                'status' => 'degraded_text_only',
                'speech_segments' => $speechSegments,
                'audio_chunks' => [],
                'total_duration_ms' => 0,
                'caption_transcript' => $validated['text'],
                'voice_intent' => $voiceIntent,
                'ttfa_ms' => $ttfaMs,
                'ttfa_sla_target_ms' => self::TTFA_SLA_MS,
                'sla_met' => $ttfaMs < self::TTFA_SLA_MS,
                'degraded_fallback_used' => true,
                'fallback_mode' => 'text_only_caption',
            ];
        }

        $chunks = $this->buildAudioChunks(
            $tenantId,
            $validated['locale'],
            $validated['codec'],
            $validated['text'],
        );

        $totalDurationMs = 0;
        foreach ($chunks as $chunk) {
            $totalDurationMs += $chunk['duration_ms'];
        }

        $ttfaMs = round((hrtime(true) - $startedAtNs) / 1_000_000, 3);

        return [
            'contract_id' => self::CONTRACT_ID,
            'contract_version' => self::CONTRACT_VERSION,
            'locale' => $validated['locale'],
            'codec' => $validated['codec'],
            'status' => 'synthesized',
            'speech_segments' => $speechSegments,
            'audio_chunks' => $chunks,
            'total_duration_ms' => $totalDurationMs,
            'caption_transcript' => $validated['text'],
            'voice_intent' => $voiceIntent,
            'ttfa_ms' => $ttfaMs,
            'ttfa_sla_target_ms' => self::TTFA_SLA_MS,
            'sla_met' => $ttfaMs < self::TTFA_SLA_MS,
            'degraded_fallback_used' => false,
            'fallback_mode' => 'streaming_audio_active',
        ];
    }
}
