<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    /**
     * Exact Issue #1 table names for Batch 7 (R20-F31..R20-F35).
     *
     * @var array<int, string>
     */
    private const STATE_TABLES = [
        'invoise_rj_deployment_release_meta_f31',
        'invoise_rj_installed_extensions_f32',
        'invoise_rj_i18n_override_bundles_f33',
        'invoise_rj_mobile_sync_cursors_f34',
        'invoise_rj_autonomous_agent_runs_f35',
    ];

    public function up(): void
    {
        foreach (self::STATE_TABLES as $tableName) {
            if (! Schema::hasTable($tableName)) {
                Schema::create($tableName, function (Blueprint $table) use ($tableName): void {
                    $table->string('id', 64)->primary();
                    $table->string('tenant_id', 64);
                    $table->string('actor_id', 128);
                    $table->string('idempotency_key', 128);
                    $table->string('status', 48);
                    $table->unsignedInteger('version')->default(1);
                    $table->longText('payload_json');
                    $table->longText('result_json');
                    $table->string('audit_checksum', 128);
                    $table->string('event_type', 160);
                    $table->boolean('degraded_fallback_used')->default(false);
                    $table->unsignedInteger('latency_ms')->default(0);
                    $table->timestamp('created_at')->useCurrent();
                    $table->timestamp('updated_at')->useCurrent();
                    $table->timestamp('deleted_at')->nullable();

                    $table->unique(['tenant_id', 'idempotency_key'], $tableName . '_tenant_idem_uq');
                    $table->index(['tenant_id', 'status', 'deleted_at'], $tableName . '_tenant_status_idx');
                    $table->index(['tenant_id', 'updated_at'], $tableName . '_tenant_updated_idx');
                });
            }
        }
    }

    public function down(): void
    {
        foreach (array_reverse(self::STATE_TABLES) as $tableName) {
            Schema::dropIfExists($tableName);
        }
    }
};
