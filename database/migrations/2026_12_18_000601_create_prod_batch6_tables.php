<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    /**
     * Exact Issue #1 table names for Batch 6 (R20-F26..R20-F30).
     *
     * @var array<int, string>
     */
    private const STATE_TABLES = [
        'invoise_rj_comms_delivery_log_f26',
        'invoise_rj_enterprise_scim_sync_f27',
        'invoise_rj_graph_sync_entities_f28',
        'invoise_rj_audio_media_sessions_f29',
        'invoise_rj_ocr_extraction_jobs_f30',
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
