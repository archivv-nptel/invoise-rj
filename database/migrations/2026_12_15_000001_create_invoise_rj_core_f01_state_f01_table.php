<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('invoise_rj_core_f01_state_f01', static function (Blueprint $table): void {
            $table->bigIncrements('id');
            $table->string('execution_id', 64)->unique();
            $table->string('tenant_id', 128);
            $table->string('idempotency_key', 191);
            $table->string('status', 48);
            $table->string('schema_version', 32)->default('internal.core.v1');
            $table->longText('payload_json');
            $table->string('request_fingerprint', 64);
            $table->string('audit_checksum', 64);
            $table->string('previous_checksum', 64)->nullable();
            $table->unsignedInteger('version')->default(1);
            $table->string('correlation_id', 64)->nullable();
            $table->string('zed_token', 255)->nullable();
            $table->boolean('degraded_fallback_used')->default(false);
            $table->timestamps();

            $table->unique(['tenant_id', 'idempotency_key'], 'uq_f01_tenant_idempotency');
            $table->index(['tenant_id', 'status'], 'idx_f01_tenant_status');
            $table->index(['tenant_id', 'execution_id'], 'idx_f01_tenant_execution');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_core_f01_state_f01');
    }
};
