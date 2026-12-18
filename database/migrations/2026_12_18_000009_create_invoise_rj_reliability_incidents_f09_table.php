<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class () extends Migration {
    public function up(): void
    {
        Schema::create('invoise_rj_reliability_incidents_f09', static function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('idempotency_key');
            $table->string('status');
            $table->longText('payload_json');
            $table->string('audit_checksum', 64);
            $table->timestamps();

            $table->unique(
                ['tenant_id', 'idempotency_key'],
                'invoise_rj_f09_tenant_idempotency_unique',
            );
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_reliability_incidents_f09');
    }
};
