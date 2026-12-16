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
 * @property string $audit_checksum
 * @property string|null $previous_checksum
 * @property int $version
 * @property string|null $correlation_id
 * @property string|null $zed_token
 * @property bool $degraded_fallback_used
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 *
 * @method static Builder<static> forTenant(string $tenantId)
 */
class TsBillingMeteringState extends Model
{
    /** @var string */
    protected $table = 'invoise_rj_core_f01_state_f01';

    /** @var list<string> */
    protected $fillable = [
        'execution_id',
        'tenant_id',
        'idempotency_key',
        'status',
        'schema_version',
        'payload_json',
        'request_fingerprint',
        'audit_checksum',
        'previous_checksum',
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
     * Safely decodes the stored JSON payload into an associative array.
     *
     * @return array<string, mixed>
     */
    public function getDecodedPayload(): array
    {
        if ($this->payload_json === '') {
            return [];
        }

        $decoded = json_decode($this->payload_json, true);

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Scopes queries to a specific tenant identifier.
     *
     * @param Builder<self> $query
     * @return Builder<self>
     */
    public function scopeForTenant(Builder $query, string $tenantId): Builder
    {
        return $query->where('tenant_id', $tenantId);
    }
}
