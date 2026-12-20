<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    /** @var array<int, string> */
    private const FEATURE_TABLES = [
        'invoise_rj_core_f01_state_f01',
        'invoise_rj_core_f02_state_f02',
        'invoise_rj_core_f03_state_f03',
        'invoise_rj_core_f04_state_f04',
        'invoise_rj_core_f05_state_f05',
    ];

    public function up(): void
    {
        foreach (self::FEATURE_TABLES as $tableName) {
            if (! Schema::hasTable($tableName)) {
                Schema::create($tableName, function (Blueprint $table) use ($tableName): void {
                    $table->string('id', 64)->primary();
                    $table->string('tenant_id', 64);
                    $table->string('actor_id', 64);
                    $table->string('idempotency_key', 128);
                    $table->string('status', 32)->default('completed');
                    $table->unsignedInteger('version')->default(1);
                    $table->json('payload_json');
                    $table->json('result_json');
                    $table->string('audit_checksum', 64);
                    $table->string('event_type', 128);
                    $table->boolean('degraded_fallback_used')->default(false);
                    $table->unsignedInteger('latency_ms')->default(0);
                    $table->timestamp('deleted_at')->nullable();
                    $table->timestamps();

                    $table->unique(['tenant_id', 'idempotency_key'], $tableName . '_tenant_idem_uq');
                    $table->index(['tenant_id', 'status', 'updated_at'], $tableName . '_tenant_status_idx');
                    $table->index(['tenant_id', 'deleted_at'], $tableName . '_tenant_deleted_idx');
                });
            }
        }

        if (! Schema::hasTable('invoise_rj_usage_quota_ledger')) {
            Schema::create('invoise_rj_usage_quota_ledger', function (Blueprint $table): void {
                $table->string('id', 64)->primary();
                $table->string('tenant_id', 64);
                $table->string('feature_id', 16);
                $table->string('record_id', 64);
                $table->unsignedInteger('units_consumed')->default(1);
                $table->string('audit_checksum', 64);
                $table->timestamp('recorded_at');

                $table->index(['tenant_id', 'feature_id'], 'invoise_usage_ledger_tenant_feat_idx');
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_usage_quota_ledger');
        foreach (array_reverse(self::FEATURE_TABLES) as $tableName) {
            Schema::dropIfExists($tableName);
        }
    }
};
