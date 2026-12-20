<?php

declare(strict_types=1);

namespace App\Production\Batch8\Services;

use App\Production\Batch1\Support\ProdFeatureException;
use App\Production\Batch1\Support\TenantResilienceGuard;
use App\Production\Batch8\Repositories\F38StandaloneWebRepository;
use App\Security\AuthenticatedPrincipal;
use App\Security\InvoiseCrypto;

/**
 * R20-F38: Standalone Web Application — Production Execution Kernel.
 *
 * Contract: COL-21 (contracts.ui.webshell.npm.v1)
 * Implements:
 *  - Standalone Web Shell Session Bootstrap & strict route allowlist validation
 *  - WCAG 2.2 AA contrast ratio enforcement (>= 4.5) and auth mode validation
 *  - Core Web Vitals threshold verification (lcp_ms < 1200, cls <= 0.05, inp_ms < 100)
 *  - Standalone L1 independence confirmation (meridian_os_dependency = false)
 *  - Command palette (Cmd/Ctrl+K) shortcuts + onboarding checklist hydration
 *  - SHA-256 session_bootstrap_digest generation
 *  - [SES-2] deterministic degraded-mode fallback banner + cached feature flags
 *  - Live SQL persistence, Idempotency-Key replay, optimistic locking (409), immutable quota ledger
 */
final class F38StandaloneWebService
{
    public const EVENT_TYPE = 'com.meridian.r20.standalone_web_application.v1';
    public const SOURCE = '/api/v2/invoise_rj/standalone-web';
    public const ALIAS_SOURCE = '/api/v2/invoise_rj/standalone-web-application';
    public const CONTRACT_VERSION = 'contracts.ui.webshell.npm.v1';

    private const WCAG_AA_MIN_CONTRAST = 4.5;
    private const CWV_LCP_MAX_MS = 1200.0;
    private const CWV_CLS_MAX = 0.05;
    private const CWV_INP_MAX_MS = 100.0;

    /** @var list<string> */
    private const ALLOWED_ROUTES = [
        '/cockpit',
        '/invoices',
        '/einvoicing',
        '/bank-reconcile',
        '/revrec',
        '/portal/:tenant',
        '/vendor-portal',
    ];

    /** @var list<string> */
    private const ALLOWED_AUTH_MODES = [
        'oidc',
        'saml',
        'passkeys',
        'api_key',
    ];

    public function __construct(
        private readonly F38StandaloneWebRepository $repository,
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
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->bootstrapWebShell($validated, $principal->tenantId, $principal->actorId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'idempotency_key' => $idempotencyKey,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $recordId = 'f38_' . bin2hex(random_bytes(10));
        $status = $degraded ? 'degraded_standalone_shell' : 'active_standalone_shell';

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
            quotaUnits: 1,
        );

        $event = TenantResilienceGuard::buildCloudEvent(
            self::EVENT_TYPE,
            self::SOURCE,
            $principal->tenantId,
            $recordId,
            [
                'status' => $record['status'],
                'active_route' => $validated['active_route'],
                'auth_mode' => $validated['auth_mode'],
                'meridian_os_dependency' => false,
                'degraded_fallback_used' => $degraded,
                'degraded_banner_active' => $degraded,
                'session_bootstrap_digest' => $computed['session_bootstrap_digest'],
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Standalone web session record not found.', retryable: false);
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
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Standalone web session record not found.', retryable: false);
        }

        $validated = $this->validatePayload($payload);
        $degraded = $this->resilience->isTenantDegraded($principal->tenantId);
        $secret = TenantResilienceGuard::resolveSigningSecret();
        $computed = $this->bootstrapWebShell($validated, $principal->tenantId, $principal->actorId, $degraded, $secret);

        $checksum = InvoiseCrypto::canonicalPayloadChecksum([
            'tenant_id' => $principal->tenantId,
            'id' => $id,
            'expected_version' => $expectedVersion,
            'payload' => $validated,
            'result' => $computed,
        ], $secret);

        $latencyMs = (int) round((hrtime(true) - $startedAt) / 1_000_000);
        $status = $degraded ? 'degraded_standalone_shell' : 'active_standalone_shell';

        $updated = $this->repository->updateWithOptimisticLock(
            tenantId: $principal->tenantId,
            id: $id,
            expectedVersion: $expectedVersion,
            status: $status,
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
            [
                'status' => $updated['status'],
                'version' => $updated['version'],
                'active_route' => $validated['active_route'],
                'degraded_fallback_used' => $degraded,
                'degraded_banner_active' => $degraded,
                'session_bootstrap_digest' => $computed['session_bootstrap_digest'],
                'audit_checksum' => $checksum,
            ],
            $secret,
        );

        return ['record' => $updated, 'event' => $event];
    }

    /**
     * @return array<string, mixed>
     */
    public function delete(AuthenticatedPrincipal $principal, string $id): array
    {
        $deleted = $this->repository->softDelete($principal->tenantId, $id);
        if (! $deleted) {
            throw new ProdFeatureException(404, 'RECORD_NOT_FOUND', 'Standalone web session record not found.', retryable: false);
        }

        return [
            'id' => $id,
            'deleted' => true,
            'quota_refunded' => false,
            'immutable_quota_consumed' => $this->repository->getConsumedQuotaUnits($principal->tenantId),
        ];
    }

    /**
     * @param  array<string, mixed>  $payload
     * @return array{
     *   contract_version: string,
     *   active_route: string,
     *   auth_mode: string,
     *   wcag_contrast_ratio: float,
     *   web_vitals: array{lcp_ms: float, cls: float, inp_ms: float},
     *   locale: string
     * }
     */
    private function validatePayload(array $payload): array
    {
        $contractVersion = trim((string) ($payload['contract_version'] ?? self::CONTRACT_VERSION));
        if ($contractVersion !== self::CONTRACT_VERSION) {
            throw new ProdFeatureException(
                400,
                'UNSUPPORTED_CONTRACT_VERSION',
                'contract_version must be ' . self::CONTRACT_VERSION . '.',
                retryable: false,
            );
        }

        $activeRoute = trim((string) ($payload['active_route'] ?? ''));
        if (! in_array($activeRoute, self::ALLOWED_ROUTES, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_WEB_ROUTE',
                'active_route must be one of: ' . implode(', ', self::ALLOWED_ROUTES) . '.',
                retryable: false,
            );
        }

        $authMode = strtolower(trim((string) ($payload['auth_mode'] ?? '')));
        if (! in_array($authMode, self::ALLOWED_AUTH_MODES, true)) {
            throw new ProdFeatureException(
                400,
                'INVALID_AUTH_MODE',
                'auth_mode must be one of: ' . implode(', ', self::ALLOWED_AUTH_MODES) . '.',
                retryable: false,
            );
        }

        $rawContrast = $payload['wcag_contrast_ratio'] ?? null;
        if (! is_numeric($rawContrast)) {
            throw new ProdFeatureException(
                400,
                'WCAG_CONTRAST_VIOLATION',
                'wcag_contrast_ratio must be a numeric value >= 4.5 for WCAG 2.2 AA compliance.',
                retryable: false,
            );
        }
        $contrastRatio = (float) $rawContrast;
        if ($contrastRatio < self::WCAG_AA_MIN_CONTRAST) {
            throw new ProdFeatureException(
                400,
                'WCAG_CONTRAST_VIOLATION',
                sprintf('wcag_contrast_ratio %.2f is below WCAG 2.2 AA minimum of 4.5.', $contrastRatio),
                retryable: false,
            );
        }

        $rawVitals = $payload['web_vitals'] ?? null;
        if (! is_array($rawVitals)) {
            throw new ProdFeatureException(
                400,
                'INVALID_WEB_VITALS',
                'web_vitals must be an object containing numeric lcp_ms, cls, and inp_ms.',
                retryable: false,
            );
        }

        $rawLcp = $rawVitals['lcp_ms'] ?? null;
        $rawCls = $rawVitals['cls'] ?? null;
        $rawInp = $rawVitals['inp_ms'] ?? null;
        if (! is_numeric($rawLcp) || ! is_numeric($rawCls) || ! is_numeric($rawInp)) {
            throw new ProdFeatureException(
                400,
                'INVALID_WEB_VITALS',
                'web_vitals fields lcp_ms, cls, and inp_ms must be numeric.',
                retryable: false,
            );
        }

        $lcpMs = (float) $rawLcp;
        $cls = (float) $rawCls;
        $inpMs = (float) $rawInp;
        if ($lcpMs < 0.0 || $cls < 0.0 || $inpMs < 0.0) {
            throw new ProdFeatureException(
                400,
                'INVALID_WEB_VITALS',
                'web_vitals values must be non-negative.',
                retryable: false,
            );
        }

        $locale = trim((string) ($payload['locale'] ?? 'en-US'));
        if ($locale === '' || ! preg_match('/^[a-z]{2}(?:-[A-Z]{2})?$/', $locale)) {
            $locale = 'en-US';
        }

        return [
            'contract_version' => $contractVersion,
            'active_route' => $activeRoute,
            'auth_mode' => $authMode,
            'wcag_contrast_ratio' => $contrastRatio,
            'web_vitals' => [
                'lcp_ms' => $lcpMs,
                'cls' => $cls,
                'inp_ms' => $inpMs,
            ],
            'locale' => $locale,
        ];
    }

    /**
     * @param  array{
     *   contract_version: string,
     *   active_route: string,
     *   auth_mode: string,
     *   wcag_contrast_ratio: float,
     *   web_vitals: array{lcp_ms: float, cls: float, inp_ms: float},
     *   locale: string
     * }  $validated
     * @return array<string, mixed>
     */
    private function bootstrapWebShell(
        array $validated,
        string $tenantId,
        string $actorId,
        bool $degraded,
        string $secret,
    ): array {
        $vitals = $validated['web_vitals'];
        $lcpPassed = $vitals['lcp_ms'] < self::CWV_LCP_MAX_MS;
        $clsPassed = $vitals['cls'] <= self::CWV_CLS_MAX;
        $inpPassed = $vitals['inp_ms'] < self::CWV_INP_MAX_MS;
        $cwvPassed = $lcpPassed && $clsPassed && $inpPassed;

        $shortcuts = [
            ['keys' => 'Cmd/Ctrl+K', 'action' => 'open_command_palette', 'route' => null],
            ['keys' => 'G then C', 'action' => 'navigate_cockpit', 'route' => '/cockpit'],
            ['keys' => 'G then I', 'action' => 'navigate_invoices', 'route' => '/invoices'],
            ['keys' => 'G then E', 'action' => 'navigate_einvoicing', 'route' => '/einvoicing'],
            ['keys' => 'G then B', 'action' => 'navigate_bank_reconcile', 'route' => '/bank-reconcile'],
            ['keys' => 'G then R', 'action' => 'navigate_revrec', 'route' => '/revrec'],
        ];

        $onboardingChecklist = [
            ['id' => 'verify_auth_mode', 'label' => 'Configure authentication (' . $validated['auth_mode'] . ')', 'completed' => true],
            ['id' => 'verify_wcag_aa', 'label' => 'Verify WCAG 2.2 AA contrast ratio', 'completed' => true],
            ['id' => 'visit_primary_workspace', 'label' => 'Open ' . $validated['active_route'], 'completed' => true],
            ['id' => 'enable_command_palette', 'label' => 'Activate Cmd/Ctrl+K quick navigation', 'completed' => true],
        ];

        $featureFlags = $degraded
            ? [
                'source' => 'cached_local_snapshot',
                'sibling_service_calls' => false,
                'offline_read_banner' => true,
                'command_palette_enabled' => true,
                'realtime_sync_enabled' => false,
            ]
            : [
                'source' => 'live_control_plane',
                'sibling_service_calls' => true,
                'offline_read_banner' => false,
                'command_palette_enabled' => true,
                'realtime_sync_enabled' => true,
            ];

        $digestSource = json_encode([
            'tenant_id' => $tenantId,
            'actor_id' => $actorId,
            'contract_version' => $validated['contract_version'],
            'active_route' => $validated['active_route'],
            'auth_mode' => $validated['auth_mode'],
            'wcag_contrast_ratio' => $validated['wcag_contrast_ratio'],
            'web_vitals' => $vitals,
            'meridian_os_dependency' => false,
            'degraded' => $degraded,
        ], JSON_UNESCAPED_SLASHES);

        $sessionBootstrapDigest = hash('sha256', (string) $digestSource);
        $sessionIntegrityHmac = hash_hmac('sha256', $tenantId . '|f38|' . $sessionBootstrapDigest, $secret);

        return [
            'contract_version' => $validated['contract_version'],
            'active_route' => $validated['active_route'],
            'allowed_routes' => self::ALLOWED_ROUTES,
            'auth_mode' => $validated['auth_mode'],
            'locale' => $validated['locale'],
            'wcag' => [
                'standard' => 'WCAG 2.2 AA',
                'contrast_ratio' => $validated['wcag_contrast_ratio'],
                'min_required' => self::WCAG_AA_MIN_CONTRAST,
                'compliant' => true,
            ],
            'standalone_independence' => [
                'meridian_os_dependency' => false,
                'layer' => 'L1_STANDALONE',
                'degraded_banner_active' => $degraded,
                'degraded_fallback_used' => $degraded,
                'feature_flags' => $featureFlags,
            ],
            'degraded_banner_active' => $degraded,
            'meridian_os_dependency' => false,
            'web_vitals' => [
                'lcp_ms' => $vitals['lcp_ms'],
                'cls' => $vitals['cls'],
                'inp_ms' => $vitals['inp_ms'],
                'thresholds' => [
                    'lcp_ms_lt' => self::CWV_LCP_MAX_MS,
                    'cls_lte' => self::CWV_CLS_MAX,
                    'inp_ms_lt' => self::CWV_INP_MAX_MS,
                ],
                'checks' => [
                    'lcp_passed' => $lcpPassed,
                    'cls_passed' => $clsPassed,
                    'inp_passed' => $inpPassed,
                ],
                'sla_met' => $cwvPassed,
            ],
            'command_palette' => [
                'trigger' => 'Cmd/Ctrl+K',
                'shortcuts' => $shortcuts,
            ],
            'onboarding_checklist' => $onboardingChecklist,
            'session_bootstrap_digest' => $sessionBootstrapDigest,
            'session_integrity_hmac_sha256' => $sessionIntegrityHmac,
        ];
    }
}
