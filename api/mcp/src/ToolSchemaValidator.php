<?php

declare(strict_types=1);

namespace Api\Mcp;

final class ToolSchemaValidator
{
    /** @var array<string, array<string, mixed>> */
    private array $tools;

    /**
     * @param array<string, array<string, mixed>>|null $customTools
     */
    public function __construct(?array $customTools = null)
    {
        $this->tools = self::defaultToolRegistry();

        if ($customTools !== null) {
            foreach ($customTools as $name => $definition) {
                $this->tools[$name] = $definition;
            }
        }
    }

    /**
     * @param array<string, mixed> $definition
     */
    public function registerTool(string $toolName, array $definition): void
    {
        $this->tools[$toolName] = $definition;
    }

    /**
     * @return list<string>
     */
    public function listToolNames(): array
    {
        return array_keys($this->tools);
    }

    /**
     * @return array<string, mixed>
     */
    public function getToolDefinition(string $toolName): array
    {
        if (!array_key_exists($toolName, $this->tools)) {
            throw DomainException::validation(
                'UNKNOWN_MCP_TOOL',
                sprintf('MCP tool "%s" is not registered in the typed schema registry.', $toolName),
                ['tool_name' => $toolName, 'available_tools' => $this->listToolNames()]
            );
        }

        return $this->tools[$toolName];
    }

    /**
     * @param array<string, mixed> $arguments
     * @param array<string, mixed>|null $overrideSchema
     * @return array{
     *     tool_name: string,
     *     schema_version: string,
     *     risk_level: string,
     *     mutating: bool,
     *     requires_hitl: bool,
     *     validated_arguments: array<string, mixed>
     * }
     */
    public function validate(string $toolName, array $arguments, ?array $overrideSchema = null): array
    {
        $definition = $this->getToolDefinition($toolName);
        $schema = $overrideSchema ?? (is_array($definition['input_schema'] ?? null) ? $definition['input_schema'] : []);

        $violations = [];
        $this->validateObject($arguments, $schema, '$', $violations);

        if ($violations !== []) {
            throw DomainException::validation(
                'SCHEMA_VALIDATION_FAILED',
                sprintf('Tool "%s" arguments failed strict JSON-Schema validation.', $toolName),
                ['tool_name' => $toolName, 'violations' => $violations]
            );
        }

        return [
            'tool_name' => $toolName,
            'schema_version' => is_string($definition['schema_version'] ?? null) ? $definition['schema_version'] : '1.0',
            'risk_level' => is_string($definition['risk_level'] ?? null) ? $definition['risk_level'] : 'LOW',
            'mutating' => (bool) ($definition['mutating'] ?? false),
            'requires_hitl' => (bool) ($definition['requires_hitl'] ?? false),
            'validated_arguments' => $arguments,
        ];
    }

    /**
     * @param array<mixed> $data
     * @param array<string, mixed> $schema
     * @param list<string> $violations
     */
    private function validateObject(array $data, array $schema, string $path, array &$violations): void
    {
        if ($data !== [] && array_is_list($data)) {
            $violations[] = sprintf('%s must be a JSON object, list given.', $path);

            return;
        }

        $properties = is_array($schema['properties'] ?? null) ? $schema['properties'] : [];
        $required = is_array($schema['required'] ?? null) ? $schema['required'] : [];
        $additionalProperties = array_key_exists('additionalProperties', $schema)
            ? (bool) $schema['additionalProperties']
            : false;

        foreach ($required as $reqField) {
            if (is_string($reqField) && !array_key_exists($reqField, $data)) {
                $violations[] = sprintf('%s.%s is required.', $path, $reqField);
            }
        }

        foreach ($data as $key => $value) {
            $keyStr = (string) $key;
            $childPath = $path . '.' . $keyStr;

            if (!array_key_exists($keyStr, $properties)) {
                if (!$additionalProperties) {
                    $violations[] = sprintf('%s is not allowed by strict tool schema.', $childPath);
                }
                continue;
            }

            $propSchema = $properties[$keyStr];
            if (is_array($propSchema)) {
                $this->validateValue($value, $propSchema, $childPath, $violations);
            }
        }
    }

    /**
     * @param mixed $value
     * @param array<string, mixed> $schema
     * @param list<string> $violations
     */
    private function validateValue(mixed $value, array $schema, string $path, array &$violations): void
    {
        $type = is_string($schema['type'] ?? null) ? $schema['type'] : null;

        if ($type !== null && !$this->matchesType($value, $type)) {
            $violations[] = sprintf('%s must be of type %s.', $path, $type);

            return;
        }

        if (is_array($schema['enum'] ?? null) && !in_array($value, $schema['enum'], true)) {
            $violations[] = sprintf('%s must be one of the allowed enum values.', $path);
        }

        if (is_string($value)) {
            $len = strlen($value);
            if (is_int($schema['minLength'] ?? null) && $len < $schema['minLength']) {
                $violations[] = sprintf('%s must be at least %d characters.', $path, $schema['minLength']);
            }
            if (is_int($schema['maxLength'] ?? null) && $len > $schema['maxLength']) {
                $violations[] = sprintf('%s must be at most %d characters.', $path, $schema['maxLength']);
            }
            if (is_string($schema['pattern'] ?? null)) {
                $delimited = '/' . str_replace('/', '\/', $schema['pattern']) . '/';
                if (preg_match($delimited, $value) !== 1) {
                    $violations[] = sprintf('%s does not match required pattern.', $path);
                }
            }
        }

        if (is_int($value) || is_float($value)) {
            if ((is_int($schema['minimum'] ?? null) || is_float($schema['minimum'] ?? null)) && $value < $schema['minimum']) {
                $violations[] = sprintf('%s must be >= %s.', $path, (string) $schema['minimum']);
            }
            if ((is_int($schema['maximum'] ?? null) || is_float($schema['maximum'] ?? null)) && $value > $schema['maximum']) {
                $violations[] = sprintf('%s must be <= %s.', $path, (string) $schema['maximum']);
            }
        }

        if ($type === 'object' && is_array($value)) {
            $this->validateObject($value, $schema, $path, $violations);
        }

        if ($type === 'array' && is_array($value) && is_array($schema['items'] ?? null)) {
            foreach ($value as $idx => $item) {
                $this->validateValue($item, $schema['items'], sprintf('%s[%d]', $path, $idx), $violations);
            }
        }
    }

    private function matchesType(mixed $value, string $type): bool
    {
        return match ($type) {
            'string' => is_string($value),
            'integer' => is_int($value),
            'number' => is_int($value) || is_float($value),
            'boolean' => is_bool($value),
            'array' => is_array($value) && array_is_list($value),
            'object' => is_array($value) && ($value === [] || !array_is_list($value)),
            default => false,
        };
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function defaultToolRegistry(): array
    {
        return [
            'invoice.read' => [
                'schema_version' => '1.0',
                'risk_level' => 'LOW',
                'mutating' => false,
                'requires_hitl' => false,
                'input_schema' => [
                    'type' => 'object',
                    'additionalProperties' => false,
                    'required' => ['invoice_id'],
                    'properties' => [
                        'invoice_id' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 64],
                        'include_line_items' => ['type' => 'boolean'],
                    ],
                ],
            ],
            'invoice.list' => [
                'schema_version' => '1.0',
                'risk_level' => 'LOW',
                'mutating' => false,
                'requires_hitl' => false,
                'input_schema' => [
                    'type' => 'object',
                    'additionalProperties' => false,
                    'required' => [],
                    'properties' => [
                        'status' => ['type' => 'string', 'enum' => ['draft', 'sent', 'paid', 'overdue']],
                        'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100],
                    ],
                ],
            ],
            'invoice.void' => [
                'schema_version' => '1.0',
                'risk_level' => 'HIGH',
                'mutating' => true,
                'requires_hitl' => true,
                'input_schema' => [
                    'type' => 'object',
                    'additionalProperties' => false,
                    'required' => ['invoice_id', 'reason'],
                    'properties' => [
                        'invoice_id' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 64],
                        'reason' => ['type' => 'string', 'minLength' => 3, 'maxLength' => 256],
                        'notify_client' => ['type' => 'boolean'],
                    ],
                ],
            ],
            'payment.refund' => [
                'schema_version' => '1.0',
                'risk_level' => 'HIGH',
                'mutating' => true,
                'requires_hitl' => true,
                'input_schema' => [
                    'type' => 'object',
                    'additionalProperties' => false,
                    'required' => ['payment_id', 'amount_cents', 'currency'],
                    'properties' => [
                        'payment_id' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 64],
                        'amount_cents' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 100000000],
                        'currency' => ['type' => 'string', 'enum' => ['USD', 'EUR', 'GBP', 'INR']],
                        'reason' => ['type' => 'string', 'maxLength' => 256],
                    ],
                ],
            ],
            'client.update_tax_id' => [
                'schema_version' => '1.0',
                'risk_level' => 'HIGH',
                'mutating' => true,
                'requires_hitl' => true,
                'input_schema' => [
                    'type' => 'object',
                    'additionalProperties' => false,
                    'required' => ['client_id', 'tax_id'],
                    'properties' => [
                        'client_id' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 64],
                        'tax_id' => ['type' => 'string', 'pattern' => '^[A-Z0-9-]{4,32}$'],
                    ],
                ],
            ],
        ];
    }
}
