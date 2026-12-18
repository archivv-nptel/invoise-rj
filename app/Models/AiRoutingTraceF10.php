<?php

declare(strict_types=1);

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * @property string $id
 * @property string $tenant_id
 * @property string $idempotency_key
 * @property string $status
 * @property string $payload_json
 * @property string $audit_checksum
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
final class AiRoutingTraceF10 extends Model
{
    protected $table = 'invoise_rj_ai_routing_traces_f10';

    protected $keyType = 'string';

    public $incrementing = false;

    /** @var list<string> */
    protected $fillable = [
        'id',
        'tenant_id',
        'idempotency_key',
        'status',
        'payload_json',
        'audit_checksum',
    ];
}
