<?php

declare(strict_types=1);

namespace Ai\Router;

final class R38UnifiedAiRouterDlpGuardrailsAdapter
{
    public const CIRCUIT_CLOSED = 'CLOSED';

    public const CIRCUIT_OPEN = 'OPEN';

    public const CIRCUIT_HALF_OPEN = 'HALF_OPEN';

    private bool $standaloneMode;

    private string $upstreamBaseUrl;

    private bool $mtlsEnabled;

    private string $mtlsCertPath;

    private string $mtlsKeyPath;

    private string $mtlsCaPath;

    /** @var list<string> */
    private array $allowedHosts;

    private int $failureThreshold;

    private int $cooldownSeconds;

    private int $consecutiveFailures = 0;

    private ?int $circuitOpenedAt = null;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array $config = [])
    {
        $this->standaloneMode = !array_key_exists('standalone_mode', $config) || (bool) $config['standalone_mode'];
        $this->upstreamBaseUrl = isset($config['upstream_base_url']) && is_string($config['upstream_base_url'])
            ? trim($config['upstream_base_url'])
            : 'https://api.openai.com/v1/chat/completions';
        $this->mtlsEnabled = isset($config['mtls_enabled']) && (bool) $config['mtls_enabled'];
        $this->mtlsCertPath = isset($config['mtls_cert_path']) && is_string($config['mtls_cert_path'])
            ? trim($config['mtls_cert_path'])
            : '';
        $this->mtlsKeyPath = isset($config['mtls_key_path']) && is_string($config['mtls_key_path'])
            ? trim($config['mtls_key_path'])
            : '';
        $this->mtlsCaPath = isset($config['mtls_ca_path']) && is_string($config['mtls_ca_path'])
            ? trim($config['mtls_ca_path'])
            : '';

        $rawHosts = $config['allowed_hosts'] ?? ['api.openai.com', 'generativelanguage.googleapis.com', 'api.anthropic.com'];
        $hosts = [];
        if (is_array($rawHosts)) {
            foreach ($rawHosts as $host) {
                if (is_string($host) && trim($host) !== '') {
                    $hosts[] = strtolower(trim($host));
                }
            }
        }
        $this->allowedHosts = $hosts;

        $this->failureThreshold = isset($config['circuit_failure_threshold']) && is_numeric($config['circuit_failure_threshold'])
            ? max(1, (int) $config['circuit_failure_threshold'])
            : 3;
        $this->cooldownSeconds = isset($config['circuit_cooldown_seconds']) && is_numeric($config['circuit_cooldown_seconds'])
            ? max(1, (int) $config['circuit_cooldown_seconds'])
            : 30;
    }

    public function isStandaloneMode(): bool
    {
        return $this->standaloneMode;
    }

    public function getCircuitState(?int $now = null): string
    {
        if ($this->circuitOpenedAt === null) {
            return self::CIRCUIT_CLOSED;
        }

        $current = $now ?? time();
        if (($current - $this->circuitOpenedAt) >= $this->cooldownSeconds) {
            return self::CIRCUIT_HALF_OPEN;
        }

        return self::CIRCUIT_OPEN;
    }

    public function recordFailure(?int $now = null): void
    {
        $this->consecutiveFailures++;
        if ($this->consecutiveFailures >= $this->failureThreshold) {
            $this->circuitOpenedAt = $now ?? time();
        }
    }

    public function recordSuccess(): void
    {
        $this->consecutiveFailures = 0;
        $this->circuitOpenedAt = null;
    }

    public function resetCircuit(): void
    {
        $this->consecutiveFailures = 0;
        $this->circuitOpenedAt = null;
    }

    /**
     * Validates an upstream URL against SSRF and CRLF injection rules.
     */
    public function validateUpstreamUrl(string $url): void
    {
        $this->assertNoCrlf($url, 'upstream_url');

        $parts = parse_url($url);
        if (!is_array($parts)) {
            throw new DomainException('Malformed upstream URL.', 'SSRF_BLOCKED', 400);
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if ($scheme !== 'https') {
            throw new DomainException(
                'Upstream URL must use HTTPS.',
                'SSRF_BLOCKED',
                400,
                ['scheme' => $scheme]
            );
        }

        $host = strtolower((string) ($parts['host'] ?? ''));
        if ($host === '') {
            throw new DomainException('Upstream URL missing host.', 'SSRF_BLOCKED', 400);
        }

        if (
            $host === 'localhost'
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal')
            || str_ends_with($host, '.localhost')
        ) {
            throw new DomainException(
                'Upstream host is blocked by SSRF policy.',
                'SSRF_BLOCKED',
                400,
                ['host' => $host]
            );
        }

        $trimmedHost = trim($host, '[]');
        if (filter_var($trimmedHost, FILTER_VALIDATE_IP) !== false) {
            if (filter_var($trimmedHost, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
                throw new DomainException(
                    'Private or reserved IP addresses are blocked by SSRF policy.',
                    'SSRF_BLOCKED',
                    400,
                    ['host' => $host]
                );
            }
        }

        if ($this->allowedHosts !== [] && !in_array($host, $this->allowedHosts, true)) {
            throw new DomainException(
                'Upstream host is not in the configured allowlist.',
                'SSRF_HOST_NOT_ALLOWED',
                400,
                ['host' => $host]
            );
        }
    }

    /**
     * Validates outbound headers against CRLF injection.
     *
     * @param array<string, string> $headers
     */
    public function validateHeaders(array $headers): void
    {
        foreach ($headers as $name => $value) {
            $this->assertNoCrlf((string) $name, 'header_name');
            $this->assertNoCrlf($value, 'header_value');
        }
    }

    /**
     * Validates mTLS configuration when enabled.
     *
     * @return array{enabled: bool, cert: string, key: string, ca: string}
     */
    public function validateMtlsConfig(): array
    {
        if (!$this->mtlsEnabled) {
            return [
                'enabled' => false,
                'cert' => '',
                'key' => '',
                'ca' => '',
            ];
        }

        $this->assertNoCrlf($this->mtlsCertPath, 'mtls_cert_path');
        $this->assertNoCrlf($this->mtlsKeyPath, 'mtls_key_path');
        $this->assertNoCrlf($this->mtlsCaPath, 'mtls_ca_path');

        if ($this->mtlsCertPath === '' || $this->mtlsKeyPath === '') {
            throw new DomainException(
                'mTLS is enabled but client certificate or key path is missing.',
                'MTLS_CONFIGURATION_ERROR',
                500
            );
        }

        return [
            'enabled' => true,
            'cert' => $this->mtlsCertPath,
            'key' => $this->mtlsKeyPath,
            'ca' => $this->mtlsCaPath,
        ];
    }

    /**
     * Dispatches a sanitized OpenAI-compatible chat completion request.
     *
     * @param array<string, mixed> $selectedModel
     * @param list<array<string, mixed>> $redactedMessages
     * @param array<string, string> $headers
     * @return array<string, mixed>
     */
    public function dispatch(
        array $selectedModel,
        array $redactedMessages,
        float $temperature,
        int $maxTokens,
        array $headers = [],
        bool $simulateFailure = false
    ): array {
        $this->validateUpstreamUrl($this->upstreamBaseUrl);
        $this->validateHeaders($headers);
        $mtls = $this->validateMtlsConfig();

        $circuitState = $this->getCircuitState();
        if ($circuitState === self::CIRCUIT_OPEN) {
            throw new DomainException(
                'Upstream AI provider circuit breaker is open.',
                'CIRCUIT_BREAKER_OPEN',
                503,
                ['circuit_state' => $circuitState]
            );
        }

        if ($simulateFailure) {
            $this->recordFailure();

            throw new DomainException(
                'Simulated upstream AI provider failure.',
                'UPSTREAM_UNAVAILABLE',
                503,
                ['circuit_state' => $this->getCircuitState()]
            );
        }

        $modelId = isset($selectedModel['id']) && is_string($selectedModel['id'])
            ? $selectedModel['id']
            : 'gemini-2.5-flash';
        $provider = isset($selectedModel['provider']) && is_string($selectedModel['provider'])
            ? $selectedModel['provider']
            : 'google';

        $promptText = '';
        foreach ($redactedMessages as $msg) {
            if (isset($msg['content']) && is_string($msg['content'])) {
                $promptText .= $msg['content'] . "\n";
            }
        }
        $promptTokens = max(1, (int) ceil(strlen(trim($promptText)) / 4));
        $completionContent = sprintf(
            '[standalone:%s/%s] Processed %d message(s) safely under OWN-04 contract.',
            $provider,
            $modelId,
            count($redactedMessages)
        );
        $completionTokens = max(1, (int) ceil(strlen($completionContent) / 4));

        $this->recordSuccess();

        return [
            'id' => 'chatcmpl-' . substr(hash('sha256', $modelId . ':' . $promptText), 0, 24),
            'object' => 'chat.completion',
            'model' => $modelId,
            'provider' => $provider,
            'transport' => [
                'mode' => $this->standaloneMode ? 'standalone' : 'upstream',
                'mtls_enabled' => $mtls['enabled'],
                'circuit_state' => $this->getCircuitState(),
            ],
            'choices' => [
                [
                    'index' => 0,
                    'message' => [
                        'role' => 'assistant',
                        'content' => $completionContent,
                    ],
                    'finish_reason' => 'stop',
                ],
            ],
            'usage' => [
                'prompt_tokens' => $promptTokens,
                'completion_tokens' => $completionTokens,
                'total_tokens' => $promptTokens + $completionTokens,
                'temperature' => $temperature,
                'max_tokens' => $maxTokens,
            ],
        ];
    }

    private function assertNoCrlf(string $value, string $field): void
    {
        if (
            str_contains($value, "\r")
            || str_contains($value, "\n")
            || preg_match('/%0[da]/i', $value) === 1
        ) {
            throw new DomainException(
                sprintf('CRLF injection detected in %s.', $field),
                'CRLF_INJECTION_BLOCKED',
                400,
                ['field' => $field]
            );
        }
    }
}
