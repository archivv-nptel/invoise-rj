<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        if (Schema::hasTable('invoise_rj_ai_routing_traces_f10')) {
            return;
        }

        Schema::create('invoise_rj_ai_routing_traces_f10', function (Blueprint $table): void {
            $table->string('id', 64)->primary();
            $table->string('tenant_id', 64)->index();
            $table->string('idempotency_key', 128);
            $table->string('status', 32);
            $table->longText('payload_json');
            $table->string('audit_checksum', 64);
            $table->timestamps();

            $table->unique(
                ['tenant_id', 'idempotency_key'],
                'invoise_rj_f10_tenant_idempotency_unique'
            );
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_ai_routing_traces_f10');
    }
};
