<?php

declare(strict_types=1);

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

/**
 * @property string $id
 * @property string $tenant_id
 * @property string $idempotency_key
 * @property string $status
 * @property string $payload_json
 * @property string $audit_checksum
 * @property \Illuminate\Support\Carbon|null $created_at
 * @property \Illuminate\Support\Carbon|null $updated_at
 */
class McpToolInvocationF12 extends Model
{
    /** @var string */
    protected $table = 'invoise_rj_mcp_tool_invocations_f12';

    /** @var string */
    protected $primaryKey = 'id';

    /** @var bool */
    public $incrementing = false;

    /** @var string */
    protected $keyType = 'string';

    /** @var list<string> */
    protected $fillable = [
        'id',
        'tenant_id',
        'idempotency_key',
        'status',
        'payload_json',
        'audit_checksum',
    ];

    /**
     * @return array<string, mixed>
     */
    public function decodedPayload(): array
    {
        $decoded = json_decode($this->payload_json, true);

        return is_array($decoded) ? $decoded : [];
    }
}
