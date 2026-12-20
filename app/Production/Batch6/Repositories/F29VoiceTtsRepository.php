<?php

declare(strict_types=1);

namespace App\Production\Batch6\Repositories;

use App\Production\Batch1\Repositories\AbstractProdStateRepository;

/**
 * Live SQL repository for R20-F29 (R02 Multilingual TTS & R10 Voice Command Mode).
 */
final class F29VoiceTtsRepository extends AbstractProdStateRepository
{
    public function tableName(): string
    {
        return 'invoise_rj_audio_media_sessions_f29';
    }

    public function featureId(): string
    {
        return 'R20-F29';
    }
}
