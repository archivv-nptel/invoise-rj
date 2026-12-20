<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use Illuminate\Contracts\View\View;

/**
 * Dynamic zero-collision interactive CRUD console for all isolated R20-F01..R20-F80 features.
 * Discovers feature manifests from config/prod_features/*.php without touching shared routes.
 */
final class ProdFeatureConsoleController extends Controller
{
    /**
     * @return list<array<string, mixed>>
     */
    public static function discoverFeatures(): array
    {
        $configDir = base_path('config/prod_features');
        if (!is_dir($configDir)) {
            return [];
        }

        $files = glob($configDir . '/*.php');
        if (!is_array($files)) {
            return [];
        }

        sort($files);
        $features = [];
        foreach ($files as $file) {
            /** @var mixed $manifest */
            $manifest = require $file;
            if (is_array($manifest) && isset($manifest['id'], $manifest['endpoint'])) {
                $features[] = $manifest;
            }
        }

        return $features;
    }

    public function index(): View
    {
        return view('production.dynamic_feature_console', [
            'features' => self::discoverFeatures(),
        ]);
    }
}
