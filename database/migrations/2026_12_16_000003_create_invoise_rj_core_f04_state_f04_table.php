<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('invoise_rj_core_f04_state_f04', function (Blueprint $table): void {
            $table->id();
            $table->string('execution_id', 128)->unique('uq_f04_state_execution_id');
            $table->string('tenant_id', 128)->index('idx_f04_state_tenant_id');
            $table->string('idempotency_key', 255);
            $table->string('status', 64)->index('idx_f04_state_status');
            $table->string('schema_version', 64)->default('internal.core.v1');
            $table->longText('payload_json');
            $table->string('request_fingerprint', 128);
            $table->string('previous_checksum', 128)->nullable();
            $table->string('audit_checksum', 128);
            $table->unsignedInteger('version')->default(1);
            $table->string('correlation_id', 128)->index('idx_f04_state_correlation_id');
            $table->string('zed_token', 255)->nullable();
            $table->boolean('degraded_fallback_used')->default(false);
            $table->timestamps();

            $table->unique(['tenant_id', 'idempotency_key'], 'uq_f04_state_tenant_idempotency');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_core_f04_state_f04');
    }
};
