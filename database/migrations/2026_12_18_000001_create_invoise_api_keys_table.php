<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('invoise_api_keys')) {
            Schema::create('invoise_api_keys', function (Blueprint $table): void {
                $table->string('id', 64)->primary();
                $table->string('tenant_id', 64)->index();
                $table->string('actor_id', 64);
                $table->string('key_name', 128);
                $table->string('token_hash', 64)->unique();
                $table->json('roles_json');
                $table->boolean('is_revoked')->default(false);
                $table->timestamp('expires_at')->nullable();
                $table->timestamp('last_used_at')->nullable();
                $table->timestamps();

                $table->index(['tenant_id', 'is_revoked'], 'invoise_api_keys_tenant_revoked_idx');
            });
        }
    }

    public function down(): void
    {
        Schema::dropIfExists('invoise_api_keys');
    }
};
