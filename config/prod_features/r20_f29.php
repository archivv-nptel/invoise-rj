<?php

declare(strict_types=1);

return [
    'id' => 'R20-F29',
    'name' => 'R02 Multilingual TTS & R10 Voice Command Mode',
    'batch' => 6,
    'issue' => 1,
    'endpoint' => '/api/v2/invoise_rj/voice-tts',
    'alias' => '/api/v2/invoise_rj/r02-multilingual-tts-r10-voice-command-mode',
    'samplePayload' => [
                        'contract_version' => 'contracts.audio.tts.http.v1',
                        'locale' => 'en-US',
                        'codec' => 'opus',
                        'text' => 'Three enterprise invoices are due this Friday.',
                        'vad_frame_energies' => [0.1, 0.72, 0.84, 0.79, 0.12, 0.08],
                        'voice_command' => 'check_overdue',
                    ],
];
