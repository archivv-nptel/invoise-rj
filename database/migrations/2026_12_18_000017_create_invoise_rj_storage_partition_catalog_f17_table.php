<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (Schema::hasTable('invoise_rj_storage_partition_catalog_f17')) {
            return;
        }

        Schema::create('invoise_rj_storage_partition_catalog_f17', function (Blueprint $table): void {
            $table->string('id')->primary();
            $table->string('tenant_id')->index();
            $table->string('idempotency_key');
            $table->string('status')->index();
            $table->longText('payload_json');
            $table->string('audit_checksum', 64);
            $table->timestamps();

            $table->unique(['tenant_id', 'idempotency_key'], 'invoise_rj_spb_f17_tenant_idem_uq');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_rj_storage_partition_catalog_f17');
    }
};
