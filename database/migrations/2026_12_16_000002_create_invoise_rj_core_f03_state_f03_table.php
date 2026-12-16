<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('invoise_rj_core_f03_state_f03', function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('execution_id', 64)->unique();
            $table->string('tenant_id', 128);
            $table->string('idempotency_key', 128);
            $table->string('status', 32);
            $table->string('schema_version', 32);
            $table->unsignedBigInteger('lamport_clock')->default(0);
            $table->longText('payload_json');
            $table->char('request_fingerprint', 64);
            $table->char('previous_checksum', 64)->nullable();
            $table->char('audit_checksum', 64);
            $table->unsignedInteger('version')->default(1);
            $table->string('correlation_id', 128)->nullable();
            $table->string('zed_token', 256)->nullable();
            $table->boolean('degraded_fallback_used')->default(false);
            $table->timestamps();

            $table->unique(['tenant_id', 'idempotency_key'], 'invoise_rj_f03_tenant_idemp_uq');
            $table->index(['tenant_id', 'status'], 'invoise_rj_f03_tenant_status_idx');
            $table->index(['tenant_id', 'execution_id'], 'invoise_rj_f03_tenant_exec_idx');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_core_f03_state_f03');
    }
};
