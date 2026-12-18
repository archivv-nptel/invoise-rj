<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StoragePartitionPlanRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, list<string>>
     */
    public function rules(): array
    {
        return [
            'table_name' => ['required', 'string', 'min:2', 'max:63'],
            'range_start' => ['required', 'string', 'min:7', 'max:10'],
            'range_end' => ['required', 'string', 'min:7', 'max:10'],
            'bucket_count' => ['sometimes', 'integer', 'min:4', 'max:256'],
            'hash_algorithm' => ['sometimes', 'string', 'in:sha256,crc32'],
            'estimated_total_rows' => ['sometimes', 'integer', 'min:1', 'max:5000000000'],
            'bucket_uri' => ['sometimes', 'nullable', 'string', 'max:512'],
            'storage_class' => ['sometimes', 'nullable', 'string', 'in:STANDARD,STANDARD_IA,GLACIER_IR'],
            'pitr_retention_days' => ['sometimes', 'integer', 'min:7', 'max:3650'],
            'pitr_target_timestamp' => ['sometimes', 'nullable', 'string', 'max:64'],
            'chunks' => ['sometimes', 'array'],
            'chunks.*.chunk_id' => ['sometimes', 'string', 'max:128'],
            'chunks.*.object_key' => ['sometimes', 'string', 'max:512'],
            'chunks.*.size_bytes' => ['sometimes', 'integer', 'min:1'],
            'chunks.*.sha256' => ['required_with:chunks', 'string'],
            'chunks.*.payload_sample' => ['sometimes', 'string'],
            'endpoint_url' => ['sometimes', 'nullable', 'string', 'max:2048'],
            'force_degraded' => ['sometimes', 'boolean'],
            'simulate_failure' => ['sometimes', 'boolean'],
        ];
    }
}
