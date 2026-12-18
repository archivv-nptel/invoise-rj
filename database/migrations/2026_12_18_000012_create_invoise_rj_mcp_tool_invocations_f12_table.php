<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('invoise_rj_mcp_tool_invocations_f12', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64)->index();
            $table->string('idempotency_key', 128);
            $table->string('status', 32)->index();
            $table->longText('payload_json');
            $table->string('audit_checksum', 64);
            $table->timestamps();

            $table->unique(['tenant_id', 'idempotency_key'], 'uq_mcp_f12_tenant_idempotency');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_mcp_tool_invocations_f12');
    }
};
