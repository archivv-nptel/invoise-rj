<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('invoise_rj_core_f02_state_f02', static function (Blueprint $table): void {
            $table->id();
            $table->string('execution_id', 64)->unique();
            $table->string('tenant_id', 128);
            $table->string('idempotency_key', 191);
            $table->string('status', 32);
            $table->string('schema_version', 32)->default('internal.core.v1');
            $table->longText('payload_json');
            $table->char('request_fingerprint', 64);
            $table->char('previous_checksum', 64)->nullable();
            $table->char('audit_checksum', 64);
            $table->unsignedInteger('version')->default(1);
            $table->string('correlation_id', 64)->nullable();
            $table->string('zed_token', 255)->nullable();
            $table->boolean('degraded_fallback_used')->default(false);
            $table->timestamps();

            $table->unique(['tenant_id', 'idempotency_key'], 'invoise_rj_f02_tenant_idem_uq');
            $table->index(['tenant_id', 'status'], 'invoise_rj_f02_tenant_status_idx');
            $table->index(['tenant_id', 'execution_id'], 'invoise_rj_f02_tenant_exec_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_core_f02_state_f02');
    }
};
