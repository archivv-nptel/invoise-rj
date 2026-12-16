<?php

declare(strict_types=1);

namespace App\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * Eloquent model representing persisted R20-F02 Multi-Currency & Automated Tax/GST execution state.
 *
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
 * @property string|null $correlation_id
 * @property string|null $zed_token
 * @property bool $degraded_fallback_used
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
class MultiCurrencyTaxState extends Model
{
    /** @var string */
    protected $table = 'invoise_rj_core_f02_state_f02';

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
     * Decode the persisted canonical JSON payload into an associative array.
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
     * Scope query strictly to a specific tenant identifier.
     *
     * @param Builder<self> $query
     * @return Builder<self>
     */
    public function scopeForTenant(Builder $query, string $tenantId): Builder
    {
        return $query->where('tenant_id', $tenantId);
    }
}
