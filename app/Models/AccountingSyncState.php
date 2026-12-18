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
class AccountingSyncState extends Model
{
    /** @var string */
    protected $table = 'invoise_rj_core_f08_state_f08';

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
}
