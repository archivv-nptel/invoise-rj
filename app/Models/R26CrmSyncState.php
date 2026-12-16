<?php

declare(strict_types=1);

namespace App\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * @property int $id
 * @property string $execution_id
 * @property string $tenant_id
 * @property string $idempotency_key
 * @property string $status
 * @property string $schema_version
 * @property string $payload_json
 * @property string $request_fingerprint
 * @property string|null $previous_checksum
 * @property string $audit_checksum
 * @property int $version
 * @property string $correlation_id
 * @property string|null $zed_token
 * @property bool $degraded_fallback_used
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
class R26CrmSyncState extends Model
{
    /** @var string */
    protected $table = 'invoise_rj_core_f04_state_f04';

    /** @var list<string> */
    protected $fillable = [
        'execution_id',
        'tenant_id',
        'idempotency_key',
        'status',
        'schema_version',
        'payload_json',
        'request_fingerprint',
        'previous_checksum',
        'audit_checksum',
        'version',
        'correlation_id',
        'zed_token',
        'degraded_fallback_used',
    ];

    /** @var array<string, string> */
    protected $casts = [
        'version' => 'integer',
        'degraded_fallback_used' => 'boolean',
    ];

    /**
     * @param Builder<self> $query
     * @return Builder<self>
     */
    public function scopeForTenant(Builder $query, string $tenantId): Builder
    {
        return $query->where('tenant_id', $tenantId);
    }

    /**
     * @return array<string, mixed>
     */
    public function getDecodedPayload(): array
    {
        $raw = $this->payload_json;
        if ($raw === '') {
            return [];
        }

        $decoded = json_decode($raw, true);

        return is_array($decoded) ? $decoded : [];
    }
}
