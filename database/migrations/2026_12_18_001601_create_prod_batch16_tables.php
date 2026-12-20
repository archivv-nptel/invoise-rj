<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    /**
     * Exact Issue #2 table names for Batch 16 (R20-F76..R20-F80).
     *
     * @var array<int, string>
     */
    private const STATE_TABLES = [
        'invoise_rj_entitlements_bus_f76',
        'invoise_rj_mcp_billing_server_f77',
        'invoise_rj_margin_leakage_auditor_f78',
        'invoise_rj_open_weight_ai_models_f79',
        'invoise_rj_nl_ai_execution_f80',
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
