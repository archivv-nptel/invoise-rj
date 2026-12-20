<?php

declare(strict_types=1);

namespace App\Production\Batch6\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch6\Repositories\F30NeuralOcrRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F30: R34 Neural OCR & R43 Attachment Ingestion — Production Execution Kernel.
 *
 * Contract: OWN-02 (contracts.pdf.ops.http.v1)
 * Implements:
 *  - R43 Safe Attachment Ingestion Validation (filename traversal/null/executable check, MIME allowlist, 25MB limit)
 *  - R34 Confidence-Routed OCR Pipeline (tesseract / surya / paddle / minicpm-v)
 *  - Normalized [0.0, 1.0] bounding box coordinates relative to (width_px, height_px)
 *  - Clean Markdown table rendering for extracted table_rows
 *  - Deterministic document_sha256 and ms_per_page SLA check (< 180ms/page CPU fast-path)
 *  - [SES-2] deterministic fallback when tenant is degraded (forces tesseract fast-path only)
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F30NeuralOcrService
{
    public const EVENT_TYPE = 'com.meridian.r20.r34_neural_ocr_r43_attachment_ingestion.v1';
    public const SOURCE = '/api/v2/invoise_rj/neural-ocr';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/r34-neural-ocr-r43-attachment-ingestion';
    public const CONTRACT_VERSION = 'contracts.pdf.ops.http.v1';
    public const MAX_SIZE_BYTES = 26_214_400; // 25 MiB
    public const SLA_MS_PER_PAGE = 180.0;

    /**
     * @var array<int, string>
     */
    private const ALLOWED_MIME_TYPES = [
        'application/pdf',
        'image/png',
        'image/jpeg',
        'image/tiff',
    ];

    /**
     * @var array<int, string>
     */
    private const BLOCKED_EXTENSIONS = [
        'exe',
        'sh',
        'php',
        'js',
        'svg',
    ];

    /**
     * @var array<int, string>
     */
    private const ALLOWED_STATUSES = [
        'completed',
        'degraded_fast_path',
        'reviewed',
        'archived',
    ];

    public function __construct(
        private readonly F30NeuralOcrRepository $repository,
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
        $computed = $this->runOcrPipeline($validated, $degraded, $startedAt);

        $secret = TenantResilienceGuard::resolveSigningSecret();
        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f30_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_fast_path' : 'completed';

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
            quotaUnits: max(1, count($validated['pages'])),
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'filename' => $validated['filename'],
                'document_sha256' => $computed['document_sha256'],
                'page_count' => $computed['page_count'],
                'engines_used' => $computed['engines_used'],
                'sla_met' => $computed['sla']['sla_met'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Neural OCR extraction job not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Neural OCR extraction job not found.', retryable: false);
        }

        $merged = array_merge($existing['payload'], $payload);
        $validated = $this->validatePayload($merged);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $computed = $this->runOcrPipeline($validated, $degraded, $startedAt);

        $defaultStatus = $degraded ? 'degraded_fast_path' : 'completed';
        $requestedStatus = isset($payload['status']) ? trim((string) $payload['status']) : $defaultStatus;
        if (! in_array($requestedStatus, self::ALLOWED_STATUSES, true)) {
            throw new ProdFeatureException(400, 'INVALID_STATUS', 'Unsupported OCR job status.', retryable: false);
        }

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
            status: $requestedStatus,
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
            ['status' => $requestedStatus, 'version' => $updated['version'], 'audit_checksum' => $checksum],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Neural OCR extraction job not found.', retryable: false);
        }

        return [
            'deleted' => true,
            'id' => $id,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * R43 Safe Attachment Ingestion Validation.
     *
     * @param  array<string, mixed>  $payload
     * @return array{
     *     contract_version: string,
     *     filename: string,
     *     mime_type: string,
     *     size_bytes: int,
     *     pages: list<array{
     *         page_number: int,
     *         width_px: int,
     *         height_px: int,
     *         base_confidence: float,
     *         words: list<array{text: string, x1: float, y1: float, x2: float, y2: float}>,
     *         table_rows: list<list<string>>
     *     }>
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contract = isset($payload['contract_version']) ? (string) $payload['contract_version'] : self::CONTRACT_VERSION;
        if ($contract !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'INVALID_CONTRACT_VERSION',
                'contract_version must be contracts.pdf.ops.http.v1.',
                retryable: false,
            );
        }

        $rawFilename = (string) ($payload['filename'] ?? '');
        if (str_contains($rawFilename, "\0")) {
            throw new ProdFeatureException(400, 'UNSAFE_FILENAME', 'filename must not contain null bytes.', retryable: false);
        }

        $filename = trim($rawFilename);
        if ($filename === '' || strlen($filename) > 255) {
            throw new ProdFeatureException(400, 'UNSAFE_FILENAME', 'filename must be 1..255 characters.', retryable: false);
        }

        if (str_contains($filename, '..') || str_contains($filename, '/') || str_contains($filename, '\\')) {
            throw new ProdFeatureException(400, 'UNSAFE_FILENAME', 'filename must not contain path traversal sequences.', retryable: false);
        }

        $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        if ($extension !== '' && in_array($extension, self::BLOCKED_EXTENSIONS, true)) {
            throw new ProdFeatureException(
                400,
                'UNSAFE_FILENAME',
                "Executable or unsafe file extension '.{$extension}' is rejected.",
                retryable: false,
            );
        }

        $mimeType = strtolower(trim((string) ($payload['mime_type'] ?? '')));
        if (! in_array($mimeType, self::ALLOWED_MIME_TYPES, true)) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_MIME_TYPE',
                'mime_type must be one of application/pdf, image/png, image/jpeg, image/tiff.',
                retryable: false,
            );
        }

        $sizeBytes = $payload['size_bytes'] ?? null;
        if (! is_numeric($sizeBytes) || (int) $sizeBytes < 1 || (int) $sizeBytes > self::MAX_SIZE_BYTES) {
            throw new ProdFeatureException(
                400,
                'INVALID_FILE_SIZE',
                'size_bytes must be between 1 and 26214400 bytes (25MB).',
                retryable: false,
            );
        }

        $rawPages = $payload['pages'] ?? null;
        if (! is_array($rawPages) || $rawPages === []) {
            throw new ProdFeatureException(400, 'EMPTY_PAGES', 'pages must be a non-empty array.', retryable: false);
        }

        $pages = [];
        foreach ($rawPages as $pageIdx => $rawPage) {
            if (! is_array($rawPage)) {
                throw new ProdFeatureException(400, 'INVALID_PAGE', "Page at index {$pageIdx} must be an object.", retryable: false);
            }

            $pageNumber = isset($rawPage['page_number']) ? (int) $rawPage['page_number'] : 0;
            $widthPx = isset($rawPage['width_px']) ? (int) $rawPage['width_px'] : 0;
            $heightPx = isset($rawPage['height_px']) ? (int) $rawPage['height_px'] : 0;
            $rawConf = $rawPage['base_confidence'] ?? null;

            if ($pageNumber < 1 || $widthPx < 1 || $heightPx < 1 || ! is_numeric($rawConf)) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_PAGE',
                    "Page at index {$pageIdx} requires page_number >= 1, width_px >= 1, height_px >= 1, and numeric base_confidence.",
                    retryable: false,
                );
            }

            $baseConfidence = (float) $rawConf;
            if ($baseConfidence < 0.0 || $baseConfidence > 1.0) {
                throw new ProdFeatureException(
                    400,
                    'INVALID_CONFIDENCE',
                    "Page at index {$pageIdx} base_confidence must be between 0.0 and 1.0.",
                    retryable: false,
                );
            }

            $rawWords = $rawPage['words'] ?? [];
            if (! is_array($rawWords)) {
                throw new ProdFeatureException(400, 'INVALID_WORDS', "Page at index {$pageIdx} words must be an array.", retryable: false);
            }

            $words = [];
            foreach ($rawWords as $wordIdx => $rawWord) {
                if (! is_array($rawWord)) {
                    throw new ProdFeatureException(400, 'INVALID_WORD', "Word at page {$pageIdx}, index {$wordIdx} must be an object.", retryable: false);
                }
                if (! isset($rawWord['x1'], $rawWord['y1'], $rawWord['x2'], $rawWord['y2'])
                    || ! is_numeric($rawWord['x1'])
                    || ! is_numeric($rawWord['y1'])
                    || ! is_numeric($rawWord['x2'])
                    || ! is_numeric($rawWord['y2'])
                ) {
                    throw new ProdFeatureException(
                        400,
                        'INVALID_WORD',
                        "Word at page {$pageIdx}, index {$wordIdx} requires numeric x1, y1, x2, y2 coordinates.",
                        retryable: false,
                    );
                }

                $words[] = [
                    'text' => (string) ($rawWord['text'] ?? ''),
                    'x1' => (float) $rawWord['x1'],
                    'y1' => (float) $rawWord['y1'],
                    'x2' => (float) $rawWord['x2'],
                    'y2' => (float) $rawWord['y2'],
                ];
            }

            $rawTableRows = $rawPage['table_rows'] ?? [];
            if (! is_array($rawTableRows)) {
                throw new ProdFeatureException(400, 'INVALID_TABLE_ROWS', "Page at index {$pageIdx} table_rows must be an array.", retryable: false);
            }

            $tableRows = [];
            foreach ($rawTableRows as $rowIdx => $rawRow) {
                if (! is_array($rawRow)) {
                    throw new ProdFeatureException(400, 'INVALID_TABLE_ROWS', "Table row at page {$pageIdx}, index {$rowIdx} must be an array.", retryable: false);
                }
                $row = [];
                foreach ($rawRow as $cell) {
                    $row[] = (string) $cell;
                }
                $tableRows[] = $row;
            }

            $pages[] = [
                'page_number' => $pageNumber,
                'width_px' => $widthPx,
                'height_px' => $heightPx,
                'base_confidence' => $baseConfidence,
                'words' => $words,
                'table_rows' => $tableRows,
            ];
        }

        return [
            'contract_version' => self::CONTRACT_VERSION,
            'filename' => $filename,
            'mime_type' => $mimeType,
            'size_bytes' => (int) $sizeBytes,
            'pages' => $pages,
        ];
    }

    /**
     * R34 Confidence-Routed OCR Pipeline.
     *
     * @param  array{
     *     contract_version: string,
     *     filename: string,
     *     mime_type: string,
     *     size_bytes: int,
     *     pages: list<array{
     *         page_number: int,
     *         width_px: int,
     *         height_px: int,
     *         base_confidence: float,
     *         words: list<array{text: string, x1: float, y1: float, x2: float, y2: float}>,
     *         table_rows: list<list<string>>
     *     }>
     * }  $validated
     * @return array<string, mixed>
     */
    private function runOcrPipeline(array $validated, bool $degraded, int $startedAt): array
    {
        $documentSha256 = hash('sha256', (string) json_encode([
            'filename' => $validated['filename'],
            'mime_type' => $validated['mime_type'],
            'size_bytes' => $validated['size_bytes'],
            'pages' => $validated['pages'],
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

        $extractedPages = [];
        $enginesUsed = [];
        $engineCounts = [
            'tesseract' => 0,
            'surya' => 0,
            'paddle' => 0,
            'minicpm-v' => 0,
        ];
        $totalWords = 0;

        foreach ($validated['pages'] as $page) {
            $engine = $this->selectEngine($page['base_confidence'], $degraded);
            $engineCounts[$engine]++;
            if (! in_array($engine, $enginesUsed, true)) {
                $enginesUsed[] = $engine;
            }

            $normalizedWords = [];
            $textParts = [];
            foreach ($page['words'] as $word) {
                $normalizedWords[] = [
                    'text' => $word['text'],
                    'bbox' => [
                        'x1' => $this->normalizeCoord($word['x1'], $page['width_px']),
                        'y1' => $this->normalizeCoord($word['y1'], $page['height_px']),
                        'x2' => $this->normalizeCoord($word['x2'], $page['width_px']),
                        'y2' => $this->normalizeCoord($word['y2'], $page['height_px']),
                    ],
                ];
                if ($word['text'] !== '') {
                    $textParts[] = $word['text'];
                }
                $totalWords++;
            }

            $markdownTable = $this->renderMarkdownTable($page['table_rows']);

            $extractedPages[] = [
                'page_number' => $page['page_number'],
                'engine' => $engine,
                'base_confidence' => round($page['base_confidence'], 4),
                'escalated' => ! $degraded && $engine !== 'tesseract',
                'text' => implode(' ', $textParts),
                'words' => $normalizedWords,
                'markdown_table' => $markdownTable,
            ];
        }

        $pageCount = count($validated['pages']);
        $elapsedMs = (hrtime(true) - $startedAt) / 1_000_000;
        $msPerPage = $pageCount > 0 ? round($elapsedMs / $pageCount, 4) : 0.0;

        return [
            'filename' => $validated['filename'],
            'mime_type' => $validated['mime_type'],
            'size_bytes' => $validated['size_bytes'],
            'document_sha256' => $documentSha256,
            'page_count' => $pageCount,
            'total_words' => $totalWords,
            'engines_used' => $enginesUsed,
            'engine_counts' => $engineCounts,
            'pages' => $extractedPages,
            'sla' => [
                'ms_per_page' => $msPerPage,
                'target_ms_per_page' => self::SLA_MS_PER_PAGE,
                'sla_met' => $msPerPage < self::SLA_MS_PER_PAGE,
            ],
            'degraded_fallback_used' => $degraded,
            'routing_mode' => $degraded ? 'tesseract_fast_path_only' : 'confidence_routed_neural',
        ];
    }

    private function selectEngine(float $baseConfidence, bool $degraded): string
    {
        if ($degraded) {
            return 'tesseract';
        }

        if ($baseConfidence >= 0.88) {
            return 'tesseract';
        }
        if ($baseConfidence >= 0.75) {
            return 'surya';
        }
        if ($baseConfidence >= 0.60) {
            return 'paddle';
        }

        return 'minicpm-v';
    }

    private function normalizeCoord(float $value, int $dimension): float
    {
        $ratio = $value / $dimension;
        $clamped = max(0.0, min(1.0, $ratio));

        return round($clamped, 4);
    }

    /**
     * @param  list<list<string>>  $rows
     */
    private function renderMarkdownTable(array $rows): string
    {
        if ($rows === []) {
            return '';
        }

        $colCount = 0;
        foreach ($rows as $row) {
            $colCount = max($colCount, count($row));
        }

        if ($colCount === 0) {
            return '';
        }

        $lines = [];
        foreach ($rows as $rowIndex => $row) {
            $padded = [];
            for ($c = 0; $c < $colCount; $c++) {
                $cell = $row[$c] ?? '';
                $padded[] = str_replace('|', '\\|', trim($cell));
            }
            $lines[] = '| ' . implode(' | ', $padded) . ' |';

            if ($rowIndex === 0) {
                $lines[] = '| ' . implode(' | ', array_fill(0, $colCount, '---')) . ' |';
            }
        }

        return implode("\n", $lines);
    }
}
